//! Post-crash banner offer and sanitized crash report preview/export.

use super::BackgroundEvent;
use super::state::App;
use crate::utils::crash_log;
use crate::utils::crash_report::{self, Crash, Identity, Report};
use crate::utils::event_xml::EventRecord;
use chrono::{DateTime, Utc};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashOffer {
    pub crash: Crash,
    pub earlier: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashSendOutcome {
    NoReport,
    Opened,
    OpenedWithClipboard,
    ClipboardFailed(String),
    BrowserFailed(String),
}

const FIRST_LOOK_BACK_DAYS: i64 = 7;
// Cap reads so a corrupt crash log cannot exhaust memory in an elevated process.
const MAX_CRASH_LOG_BYTES: u64 = 256 * 1024;

pub(super) fn read_bounded_crash_log(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    let file = crate::utils::fs_stats::open_no_follow(path, &mut opts).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_CRASH_LOG_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

impl App {
    pub fn start_crash_check(&mut self) {
        if self.is_first_start_modal_open() {
            self.overlays.deferred_crash_check = true;
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (host, tx) = (Arc::clone(&self.host), self.bg_tx.clone());
        handle.spawn(async move {
            let (logs, events) = host.probe_crashes().await;
            let _ = tx.send(BackgroundEvent::CrashesFound { logs, events });
        });
    }

    pub fn offer_crashes(&mut self, logs: &[String], events: &[EventRecord], now: DateTime<Utc>) {
        let seen_until = self
            .config
            .crashes_offered_until
            .unwrap_or(now - chrono::Duration::days(FIRST_LOOK_BACK_DAYS));
        let crashes = crash_report::crashes_since(logs, events, seen_until);
        self.config.crashes_offered_until = Some(now);
        if !self.is_first_start_modal_open() {
            let _ = self.persist_config();
        }
        self.overlays.crash_offer = crashes.first().map(|c| CrashOffer {
            crash: c.clone(),
            earlier: crashes.len() - 1,
        });
    }

    pub fn dismiss_crash_offer(&mut self) {
        self.overlays.crash_offer = None;
    }
    pub fn crash_report(&self) -> Option<&Report> {
        self.modals.crash_report.as_ref()
    }
    pub fn open_crash_report(&mut self) {
        if let Some(offer) = &self.overlays.crash_offer {
            self.modals.crash_report = Some(Report::of(
                &offer.crash,
                &Identity::of_this_pc(),
                &crash_log::windows_build(),
            ));
        }
    }
    pub fn close_crash_report(&mut self) {
        self.modals.crash_report = None;
    }

    // Keep modal and offer open on clipboard or browser failure so Copy/Save stays available.
    pub fn send_crash_report(&mut self) -> CrashSendOutcome {
        let Some(report) = self.modals.crash_report.as_ref() else {
            return CrashSendOutcome::NoReport;
        };
        let draft = report.draft();
        if let Some(text) = draft.to_paste.as_deref()
            && let Err(e) = self.host.copy_to_clipboard(text)
        {
            self.status_message = Some(format!(
                "Could not copy the crash log to the clipboard: {e}. Use Copy or Save to file."
            ));
            return CrashSendOutcome::ClipboardFailed(e);
        }
        match self.host.open_issue_form(&draft.url) {
            Ok(()) => {
                self.status_message = Some(if draft.to_paste.is_some() {
                    "The bug report form is open in your browser. The crash log is on the clipboard: paste it into \"Anything else\".".to_string()
                } else {
                    "The bug report form is open in your browser.".to_string()
                });
                self.modals.crash_report = None;
                self.overlays.crash_offer = None;
                if draft.to_paste.is_some() {
                    CrashSendOutcome::OpenedWithClipboard
                } else {
                    CrashSendOutcome::Opened
                }
            }
            Err(e) => {
                self.status_message = Some(e.clone());
                CrashSendOutcome::BrowserFailed(e)
            }
        }
    }

    pub fn save_crash_report(&mut self) {
        let Some(report) = &self.modals.crash_report else {
            return;
        };
        let path = self.host.reports_dir().join(format!(
            "winmedic_crash_report_{}.txt",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        ));
        self.status_message = Some(
            match crate::utils::fs_stats::write_atomic_no_follow(&path, report.preview().as_bytes())
            {
                Ok(()) => format!("Crash report saved: {}", path.display()),
                Err(e) => format!("The crash report could not be saved: {e}"),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::host::RecordingHost;
    use crate::utils::decode::decode_output;
    use crate::utils::event_xml::parse_events;
    use crate::utils::test_tmp::TempDir;
    use chrono::TimeZone;
    use std::time::Duration;

    fn own_crash() -> Vec<EventRecord> {
        parse_events(&decode_output(include_bytes!(
            "../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin"
        )))
    }
    fn day_after() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 13, 22, 0, 0).unwrap()
    }

    #[test]
    fn offer_dedup_lookback_and_browser_failure_gate() {
        let mut app = App::new();
        app.offer_crashes(&[], &own_crash(), day_after());
        assert!(app.overlays.crash_offer.is_some());
        app.dismiss_crash_offer();
        app.offer_crashes(&[], &own_crash(), day_after() + chrono::Duration::hours(1));
        assert_eq!(app.overlays.crash_offer, None);

        let mut old = App::new();
        old.offer_crashes(
            &[],
            &own_crash(),
            day_after() + chrono::Duration::days(FIRST_LOOK_BACK_DAYS),
        );
        assert_eq!(old.overlays.crash_offer, None);

        let host = RecordingHost::shared();
        host.set_issue_form_result(Err("rejected".into()));
        let mut refused = App::with_host(host);
        assert_eq!(refused.send_crash_report(), CrashSendOutcome::NoReport);
        refused.offer_crashes(&[], &own_crash(), day_after());
        refused.open_crash_report();
        assert_eq!(
            refused.send_crash_report(),
            CrashSendOutcome::BrowserFailed("rejected".into())
        );
        assert!(refused.crash_report().is_some() && refused.overlays.crash_offer.is_some());
    }

    #[test]
    fn clipboard_gate_save_matches_preview_and_bounded_log_cap() {
        let dir = TempDir::new("crash_offer_clip");
        let host = RecordingHost::shared();
        host.set_reports_dir(dir.path().to_path_buf());
        host.set_clipboard_result(Err("busy".into()));
        let mut app = App::with_host(host.clone());
        app.overlays.crash_offer = Some(CrashOffer {
            crash: Crash {
                when: day_after(),
                summary: "panic".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                windows: Some("Windows 11".into()),
                mode: Some("window".into()),
                log: "frame 0x1000 winmedic.exe\n".repeat(120),
            },
            earlier: 0,
        });
        app.open_crash_report();
        assert_eq!(
            app.send_crash_report(),
            CrashSendOutcome::ClipboardFailed("busy".into())
        );
        assert!(app.crash_report().is_some() && app.overlays.crash_offer.is_some());
        app.save_crash_report();
        let saved: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(
            std::fs::read_to_string(saved[0].path()).unwrap(),
            app.crash_report().unwrap().preview()
        );

        host.set_clipboard_result(Ok(()));
        assert_eq!(
            app.send_crash_report(),
            CrashSendOutcome::OpenedWithClipboard
        );
        assert!(app.crash_report().is_none() && app.overlays.crash_offer.is_none());

        let log = dir.write_file("big.log", vec![b'A'; (MAX_CRASH_LOG_BYTES as usize) + 4096]);
        assert_eq!(
            read_bounded_crash_log(&log).unwrap().len(),
            MAX_CRASH_LOG_BYTES as usize
        );
    }

    #[tokio::test]
    async fn start_crash_check_is_inert_by_default_and_uses_host() {
        let mut inert = App::new();
        inert.start_crash_check();
        let ev = tokio::time::timeout(Duration::from_secs(5), inert.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(ev, BackgroundEvent::CrashesFound { logs, events } if logs.is_empty() && events.is_empty())
        );

        let host = RecordingHost::shared();
        host.set_crash_probe_result(vec![], own_crash());
        let mut app = App::with_host(host.clone());
        app.start_crash_check();
        let ev = tokio::time::timeout(Duration::from_secs(5), app.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host.crash_probe_calls(), 1);
        assert!(
            matches!(ev, BackgroundEvent::CrashesFound { events, .. } if events.len() == own_crash().len())
        );
    }

    #[cfg(windows)]
    #[test]
    fn save_crash_report_rejects_ntfs_junction_reports_dir() {
        let root = TempDir::new("crash_offer_junc");
        let victim = root.create_dir("victim");
        let link = root.join("reports_link");
        crate::app::test_helpers::make_junction(&link, &victim);
        let host = RecordingHost::shared();
        host.set_reports_dir(link.clone());
        let mut app = App::with_host(host);
        app.offer_crashes(&[], &own_crash(), day_after());
        app.open_crash_report();
        app.save_crash_report();
        assert!(std::fs::read_dir(&victim).unwrap().next().is_none());
        std::fs::remove_dir(&link).unwrap();
    }
}
