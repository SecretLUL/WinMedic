//! CAPI2 Event 4107 (corrupted/expired CTL / AuthRoot cache) check and repair.
//!
//! Windows' Cryptographic Services (`cryptsvc`) automatically downloads the
//! third-party root Certificate Trust List (`authrootstl.cab`) from Windows
//! Update. When the Cryptnet URL cache holds a corrupted or expired cabinet
//! file, Windows logs `Microsoft-Windows-CAPI2` Event 4107 in the `Application`
//! event log ("Failed extract of third-party root list from auto update cab"),
//! which can break HTTPS/TLS certificate validation, Windows Update, Microsoft
//! Store, and code-signature verification.
//!
//! Detection queries the `Application` event log via language-neutral
//! `wevtutil qe ... /f:xml` ([`crate::utils::event_xml`]) over the last 30 days
//! for failure Event `4107` and its direct success counterparts (`4098` —
//! successful auto-update retrieval of the third-party root list CAB; `4111` —
//! successful auto-update of the third-party root list, verified against the
//! Windows `Microsoft-Windows-CAPI2` manifest). Only Event `4107` occurrences
//! strictly newer than the most recent `4098`/`4111` success count, and at
//! least [`MIN_OCCURRENCES`] (2) are required to avoid one-off transient
//! network hiccups. Failed or refused queries record [`NOT_CHECKED`] in
//! [`Unchecked`] instead of reporting healthy.
//!
//! Repair strictly respects `auto_restart_services`:
//! - When `auto_restart_services` is `true`, the finding is offered as an
//!   opt-in `RiskScore::High` repair (unticked by default, no reboot required,
//!   pinned to [`RepairPhase::PoliciesAndServices`] so Phase 1 network/DNS/
//!   proxy/clock repairs complete before fetching fresh AuthRoot data). It
//!   stops `cryptsvc` (and running dependents via
//!   [`crate::utils::service::with_stopped_services`]), clears the elevated
//!   user Cryptnet URL cache (`certutil -urlcache * delete`) and best-effort
//!   service account caches (`-sid 24` NetworkService used by `cryptsvc`,
//!   `-sid 22` LocalSystem, and `-sid 23` LocalService), restarts `cryptsvc`
//!   and verifies its running state via `sc query`, and verifies a fresh
//!   AuthRoot CTL download via `certutil -generateSSTFromWU` into a temporary
//!   file that is removed immediately afterward.
//! - When `auto_restart_services` is `false`, the scan emits clear advice-only
//!   ([`BY_HAND`]) remediation instructions, and calling `fix_capi2_cache`
//!   refuses cleanly without stopping any service.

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

/// Stable issue ID for recurring CAPI2 Event 4107 CTL/AuthRoot failures.
pub const ISSUE_ID: &str = "net_capi2_ctl_corrupt";

/// User-facing `not_checked` note when the Application event log could not be
/// queried for CAPI2 Event 4107.
pub const NOT_CHECKED: &str = "CAPI2 certificate cache errors (Event 4107) were not checked: the Application event log could not be read.";

/// Windows Event Log provider name for CAPI2 Event 4107 (logged on the
/// `Application` channel).
pub const CAPI2_PROVIDER: &str = "Microsoft-Windows-CAPI2";

/// Event ID for "Failed extract of third-party root list from auto update cab".
pub const CAPI2_CTL_EVENT_ID: u32 = 4107;

/// Event IDs logged on the `Application` channel when Windows successfully
/// retrieves (`4098`) or updates (`4111`) the third-party root list CAB
/// (verified via `wevtutil gp Microsoft-Windows-CAPI2 /ge:true /gm:true`).
/// Any Event `4107` older than or equal to the newest of these is resolved.
pub const CAPI2_CTL_SUCCESS_EVENT_IDS: [u32; 2] = [4098, 4111];

/// Lookback window in days.
pub const LOOKBACK_DAYS: u64 = 30;

/// Lookback window in milliseconds for `wevtutil` XPath `timediff(@SystemTime)`.
pub const LOOKBACK_MS: u64 = LOOKBACK_DAYS * 24 * 3_600_000;

/// Minimum recurring occurrences within [`LOOKBACK_DAYS`] required before
/// raising a finding (filters out one-off transient network hiccups).
pub const MIN_OCCURRENCES: usize = 2;

/// Maximum events requested from `wevtutil` (newest first).
const MAX_EVENTS: usize = 200;

/// Windows service owning the cryptographic catalog and certificate caches.
const CRYPTSVC: &str = "cryptsvc";

/// Well-known Windows service account `WELL_KNOWN_SID_TYPE` values passed to
/// `certutil -sid <id> -urlcache * delete`:
/// - `24`: `NetworkService` (`NT AUTHORITY\NetworkService`, the service account of `cryptsvc`)
/// - `22`: `LocalSystem` (`NT AUTHORITY\SYSTEM`)
/// - `23`: `LocalService` (`NT AUTHORITY\LocalService`)
pub const SERVICE_CACHE_SIDS: [(&str, &str); 3] = [
    ("24", "NetworkService"),
    ("22", "LocalSystem"),
    ("23", "LocalService"),
];

/// Build the language-neutral `wevtutil` arguments querying `Application` for
/// `Microsoft-Windows-CAPI2` failure Event `4107` and success Events `4098` /
/// `4111` within the last 30 days.
pub fn capi2_events_query() -> Vec<String> {
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{CAPI2_PROVIDER}'] and (EventID={CAPI2_CTL_EVENT_ID} or EventID=4098 or EventID=4111) and TimeCreated[timediff(@SystemTime) <= {LOOKBACK_MS}]"
        ),
        MAX_EVENTS,
    )
}

/// Summary of recurring CAPI2 Event 4107 occurrences parsed from XML events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capi2Summary {
    pub count: usize,
    pub newest_summary: Option<String>,
    pub oldest_summary: Option<String>,
    pub cab_urls: Vec<String>,
    pub recent_lines: Vec<String>,
}

/// Filter `events` to `Microsoft-Windows-CAPI2` Event 4107 failures that
/// occurred strictly after the newest Event `4098` / `4111` success, and
/// summarize them when at least [`MIN_OCCURRENCES`] unresolved failures exist.
pub fn summarize_capi2_4107(events: &[EventRecord]) -> Option<Capi2Summary> {
    let capi2: Vec<&EventRecord> = events
        .iter()
        .filter(|e| e.provider.eq_ignore_ascii_case(CAPI2_PROVIDER))
        .collect();

    let last_success = capi2
        .iter()
        .filter(|e| CAPI2_CTL_SUCCESS_EVENT_IDS.contains(&e.event_id))
        .filter_map(|e| logged_at(e))
        .max();

    let matching: Vec<&EventRecord> = capi2
        .into_iter()
        .filter(|e| e.event_id == CAPI2_CTL_EVENT_ID)
        .filter(|e| match last_success {
            Some(recovered_at) => logged_at(e).is_some_and(|when| when > recovered_at),
            None => true,
        })
        .collect();
    if matching.len() < MIN_OCCURRENCES {
        return None;
    }

    let mut cab_urls: Vec<String> = Vec::new();
    for event in &matching {
        for (_, value) in &event.data {
            let trimmed = value.trim();
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && !cab_urls.iter().any(|u| u.eq_ignore_ascii_case(trimmed))
            {
                cab_urls.push(trimmed.to_string());
            }
        }
    }

    let recent_lines: Vec<String> = matching
        .iter()
        .take(5)
        .map(|event| event.summary())
        .collect();

    Some(Capi2Summary {
        count: matching.len(),
        newest_summary: matching.first().map(|e| e.summary()),
        oldest_summary: matching.last().map(|e| e.summary()),
        cab_urls,
        recent_lines,
    })
}

/// Scan entry point called by `NetworkModule::scan`.
///
/// Queries the Application event log for recurring CAPI2 Event 4107 failures
/// over the last 30 days. When `auto_restart_services` is `false`, returns an
/// advice-only finding instead of an automated service-restarting repair.
pub(crate) async fn scan_capi2(
    runner: &dyn CommandRunner,
    auto_restart_services: bool,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let query = capi2_events_query();
    let args: Vec<&str> = query.iter().map(String::as_str).collect();
    let output = runner
        .run("wevtutil.exe", &args, Duration::from_secs(15))
        .await;

    let events = match read_events(output) {
        Ok(events) => events,
        Err(_) => {
            not_checked.push(NOT_CHECKED);
            return Vec::new();
        }
    };

    let Some(summary) = summarize_capi2_4107(&events) else {
        return Vec::new();
    };

    vec![build_capi2_issue(&summary, auto_restart_services)]
}

fn build_capi2_issue(summary: &Capi2Summary, auto_restart_services: bool) -> Issue {
    let mut details = vec![
        format!("Event Log: Application ({CAPI2_PROVIDER}, Event ID {CAPI2_CTL_EVENT_ID})"),
        format!(
            "Unresolved occurrences since last successful AuthRoot update (4098/4111) in last {LOOKBACK_DAYS} days: {}",
            summary.count
        ),
        "Cache scope note: certutil -urlcache * delete clears the elevated user CryptnetUrlCache; WinMedic also clears the NetworkService (-sid 24, used by cryptsvc), LocalSystem (-sid 22), and LocalService (-sid 23) service caches on a best-effort basis."
            .to_string(),
    ];
    if !summary.cab_urls.is_empty() {
        details.push(format!(
            "Failing CTL URL(s): {}",
            summary.cab_urls.join(", ")
        ));
    }
    if !summary.recent_lines.is_empty() {
        details.push("Recent events:".to_string());
        for line in &summary.recent_lines {
            details.push(format!("  {line}"));
        }
    }

    let description = format!(
        "Windows logged {} CAPI2 Event 4107 failures in the last {LOOKBACK_DAYS} days while extracting the third-party root Certificate Trust List (AuthRoot CTL) from Windows Update. A corrupted or stale Cryptnet URL cache causes repeated certificate chain validation errors affecting HTTPS websites, Windows Update, the Microsoft Store, and signed installers.",
        summary.count
    );

    if !auto_restart_services {
        return Issue::new(
            ISSUE_ID,
            "network",
            format!(
                "Recurring CAPI2 certificate cache errors ({}x Event 4107)",
                summary.count
            ),
            "Network & DNS",
            Severity::Warning,
            RiskScore::High,
            format!(
                "{description} Automatic service restarts are currently turned off in WinMedic settings, so WinMedic will not stop and restart Cryptographic Services (cryptsvc) automatically."
            ),
            details.join("\n"),
            "Clear the Cryptnet URL cache, restart Cryptographic Services (cryptsvc), and refresh the AuthRoot CTL",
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
        .with_advice_only()
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_benefit(RepairBenefit::Internet);
    }

    let mut issue = Issue::new(
        ISSUE_ID,
        "network",
        format!(
            "Recurring CAPI2 certificate cache errors ({}x Event 4107)",
            summary.count
        ),
        "Network & DNS",
        Severity::Warning,
        RiskScore::High,
        format!(
            "{description} Clearing the Cryptnet URL cache, restarting Cryptographic Services (cryptsvc), and verifying a fresh AuthRoot download resolves stale cache corruption. Left unselected because restarting cryptsvc (and any running dependent services) briefly interrupts certificate validation."
        ),
        details.join("\n"),
        "Clear the Cryptnet URL cache, restart Cryptographic Services (cryptsvc), and verify AuthRoot CTL refresh",
        vec![
            "Verify Cryptographic Services (cryptsvc) is not disabled".to_string(),
            "Stop cryptsvc (after any running dependent services)".to_string(),
            "Clear the Cryptnet URL cache for the elevated user and service accounts (NetworkService -sid 24, LocalSystem -sid 22, LocalService -sid 23)"
                .to_string(),
            "Start cryptsvc (and any stopped dependent services) and verify running state"
                .to_string(),
            "Verify a fresh AuthRoot certificate list download from Windows Update (certutil -generateSSTFromWU)"
                .to_string(),
        ],
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::Internet);
    issue.is_selected = false;
    issue
}

/// Repair entry point called by `NetworkModule::fix` for [`ISSUE_ID`].
pub(crate) async fn fix_capi2_cache(
    runner: Arc<dyn CommandRunner>,
    auto_restart_services: bool,
) -> Result<String, String> {
    if !auto_restart_services {
        return Err(
            "Skipped: refreshing the CAPI2 certificate cache requires stopping and restarting Cryptographic Services (cryptsvc). Turn on 'Restart services automatically' in the settings, or run 'certutil -urlcache * delete' and restart cryptsvc manually."
                .to_string(),
        );
    }
    let app_root = crate::utils::known_folders::app_data_dir();
    let pinned_tmp =
        crate::utils::acl::open_app_tmp_dir_at(&app_root, true, true).map_err(|e| {
            format!(
                "Could not prepare secure temporary directory {}: {e}",
                app_root.join("tmp").display()
            )
        })?;
    fix_capi2_cache_with_temp_dir(runner, auto_restart_services, pinned_tmp.path()).await
}

/// Testable helper validating a custom `%ProgramData%\WinMedic` root through
/// the central gatekeeper before invoking [`fix_capi2_cache_with_temp_dir`].
#[cfg(test)]
async fn fix_capi2_cache_with_checked_root(
    runner: Arc<dyn CommandRunner>,
    auto_restart_services: bool,
    app_root: &Path,
    require_admin_acl: bool,
) -> Result<String, String> {
    let pinned_tmp = crate::utils::acl::open_app_tmp_dir_at(app_root, true, require_admin_acl)
        .map_err(|e| format!("Could not prepare secure temporary directory: {e}"))?;
    fix_capi2_cache_with_temp_dir(runner, auto_restart_services, pinned_tmp.path()).await
}

async fn fix_capi2_cache_with_temp_dir(
    runner: Arc<dyn CommandRunner>,
    auto_restart_services: bool,
    temp_dir: &Path,
) -> Result<String, String> {
    let restart_note = |restart: &RestartOutcome| {
        restart.error_note(
            "Cryptographic Services (cryptsvc) and its dependent services were started again.",
            "Restart Windows to start them.",
            "Restart Windows if certificate validation fails.",
        )
    };

    let runner_work = runner.clone();
    let outcome = service::with_stopped_services(
        runner.clone(),
        &[CRYPTSVC],
        ScopedStopPolicy {
            auto_restart_services,
            require_enabled: true,
        },
        || async move {
            let clear_res = runner_work
                .run(
                    "certutil.exe",
                    &["-urlcache", "*", "delete"],
                    Duration::from_secs(30),
                )
                .await;

            match clear_res {
                Ok(out) if out.success => {}
                Ok(out) => {
                    return Err(format!(
                        "certutil -urlcache * delete failed (exit code {:?}): {}",
                        out.exit_code,
                        first_non_empty(&out.stderr, &out.stdout)
                    ));
                }
                Err(err) => {
                    return Err(format!(
                        "certutil -urlcache * delete could not be run: {err}"
                    ));
                }
            }

            // Best-effort service account CryptnetUrlCache cleanup:
            // - `-sid 24`: NetworkService (actual service account of `cryptsvc`)
            // - `-sid 22`: LocalSystem (machine-wide system services)
            // - `-sid 23`: LocalService
            let mut cleared_service_caches = Vec::new();
            for (sid, account_name) in SERVICE_CACHE_SIDS {
                let cleared = runner_work
                    .run(
                        "certutil.exe",
                        &["-sid", sid, "-urlcache", "*", "delete"],
                        Duration::from_secs(30),
                    )
                    .await
                    .is_ok_and(|out| out.success);
                if cleared {
                    cleared_service_caches.push(format!("{account_name} (-sid {sid})"));
                }
            }

            Ok(cleared_service_caches)
        },
    )
    .await;

    let ScopedStopOutput {
        value: cleared_service_caches,
        restart,
    } = match outcome {
        Ok(out) => out,
        Err(ScopedStopError::RestartDisallowed) => {
            return Err(
                "Skipped: refreshing the CAPI2 certificate cache requires stopping and restarting Cryptographic Services (cryptsvc). Turn on 'Restart services automatically' in the settings, or run 'certutil -urlcache * delete' and restart cryptsvc manually."
                    .to_string(),
            );
        }
        Err(ScopedStopError::Disabled(_)) => {
            return Err(
                "Cryptographic Services (cryptsvc) is disabled. Re-enable cryptsvc first before refreshing the CAPI2 certificate cache."
                    .to_string(),
            );
        }
        Err(ScopedStopError::NotInstalled(_)) => {
            return Err(
                "Cryptographic Services (cryptsvc) is not installed on this system.".to_string(),
            );
        }
        Err(ScopedStopError::ConfigQueryFailed { error, .. }) => {
            return Err(format!(
                "Could not read Cryptographic Services (cryptsvc) configuration before repair: {error}"
            ));
        }
        Err(ScopedStopError::StopFailed { error, restart }) => {
            return Err(format!(
                "{error}, so the Cryptnet URL cache was not cleared. {}",
                restart_note(&restart)
            ));
        }
        Err(ScopedStopError::WorkFailed { error, restart }) => {
            return Err(format!("{error}. {}", restart_note(&restart)));
        }
    };

    // Confirm cryptsvc (and any stopped dependent services) returned to a
    // running state via `sc query`.
    match restart {
        RestartOutcome::AllRunning => {}
        RestartOutcome::NotRunning(not_running) => {
            return Err(format!(
                "Cleared the Cryptnet URL cache, but these services did not return to a running state: {}. Restart Windows to start them.",
                RestartOutcome::format_not_running(&not_running)
            ));
        }
        RestartOutcome::VerifyFailed(err) => {
            return Err(format!(
                "Cleared the Cryptnet URL cache, but could not verify that Cryptographic Services (cryptsvc) started again: {err}"
            ));
        }
    }

    // Read-back / refresh verification: fetch the current AuthRoot CTL from
    // Windows Update into a temporary .sst file inside the pinned admin-only
    // `%ProgramData%\WinMedic\tmp` directory and remove it immediately.
    let sst_name = format!(
        "winmedic_authroot_{}_{}.sst",
        std::process::id(),
        chrono::Local::now().format("%Y%m%d_%H%M%S_%f")
    );
    let sst_path = temp_dir.join(&sst_name);
    let sst_arg = sst_path.to_string_lossy().into_owned();
    let refresh_res = runner
        .run(
            "certutil.exe",
            &["-generateSSTFromWU", &sst_arg],
            Duration::from_secs(60),
        )
        .await;
    let _ = crate::utils::fs_stats::remove_verified_file(temp_dir, std::ffi::OsStr::new(&sst_name));

    match refresh_res {
        Ok(out) if out.success => {
            let scope_note = if cleared_service_caches.is_empty() {
                "Cleared the elevated user Cryptnet URL cache (service account -sid 24/-sid 22/-sid 23 cache cleanup was not available on this host)".to_string()
            } else {
                format!(
                    "Cleared the elevated user Cryptnet URL cache and service caches ({})",
                    cleared_service_caches.join(", ")
                )
            };
            Ok(format!(
                "{scope_note}, restarted Cryptographic Services (cryptsvc), and verified a fresh AuthRoot certificate list download from Windows Update. Once Windows records a successful AuthRoot update (Event 4098/4111), older Event 4107 entries are ignored on subsequent scans."
            ))
        }
        Ok(out) => Err(format!(
            "Cleared the Cryptnet URL cache and verified Cryptographic Services (cryptsvc) is running again, but refreshing the AuthRoot certificate list from Windows Update failed (certutil -generateSSTFromWU exit code {:?}): {}. Check internet connectivity, proxy settings, or whether AuthRoot auto-update is disabled by policy.",
            out.exit_code,
            first_non_empty(&out.stderr, &out.stdout)
        )),
        Err(err) => Err(format!(
            "Cleared the Cryptnet URL cache and verified Cryptographic Services (cryptsvc) is running again, but certutil -generateSSTFromWU could not be run: {err}"
        )),
    }
}

fn first_non_empty<'a>(primary: &'a str, secondary: &'a str) -> &'a str {
    primary
        .lines()
        .chain(secondary.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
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
        assert!(junc_err.contains("link or junction"), "{junc_err}");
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
