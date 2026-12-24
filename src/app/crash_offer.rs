//! Offering WinMedic's own last crash, and sending the report (#236).
//!
//! Only the window offers; `--scan` and `--auto-fix` only leave their crash
//! logs behind. Each crash is offered once, at the next start of
//! the window, in a banner that takes no keys.

use super::BackgroundEvent;
use super::state::App;
use crate::utils::crash_log;
use crate::utils::crash_report::{self, Crash, Identity, Report};
use crate::utils::event_xml::EventRecord;
use chrono::{DateTime, Utc};
use std::sync::Arc;

/// The crash the banner offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashOffer {
    pub crash: Crash,
    /// How many crashes before it came since the last offer.
    pub earlier: usize,
}

/// Structured outcome of [`App::send_crash_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashSendOutcome {
    /// No crash report modal was open.
    NoReport,
    /// The bug report form opened in the browser with the full crash log in the URL.
    Opened,
    /// The overflow crash log was copied to the clipboard and the bug report form opened.
    OpenedWithClipboard,
    /// Copying the overflow crash log to the clipboard failed; modal and offer stay open.
    ClipboardFailed(String),
    /// Opening the bug report form in the browser failed; modal and offer stay open.
    BrowserFailed(String),
}

/// How far back the first start of a version with these offers looks: the
/// crashes of the version it replaced are worth offering once too.
const FIRST_LOOK_BACK_DAYS: i64 = 7;

/// Upper bound on bytes read from any single `%ProgramData%\WinMedic\logs\crash-*.log`
/// file so a huge or corrupt log cannot exhaust memory in an elevated process.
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
    /// Read the crash logs and what Windows logged of WinMedic's crashes, for
    /// [`App::offer_crashes`]. The desktop front end calls it once, as it
    /// calls the update check.
    pub fn start_crash_check(&mut self) {
        if self.is_first_start_modal_open() {
            self.overlays.deferred_crash_check = true;
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let host = Arc::clone(&self.host);
        let tx = self.bg_tx.clone();
        handle.spawn(async move {
            let (logs, events) = host.probe_crashes().await;
            let _ = tx.send(BackgroundEvent::CrashesFound { logs, events });
        });
    }

    /// Offer the newest crash since the last look, and remember that everything
    /// up to `now` has been looked at: each crash is offered once.
    pub fn offer_crashes(&mut self, logs: &[String], events: &[EventRecord], now: DateTime<Utc>) {
        let seen_until = self
            .config
            .crashes_offered_until
            .unwrap_or(now - chrono::Duration::days(FIRST_LOOK_BACK_DAYS));
        let crashes = crash_report::crashes_since(logs, events, seen_until);
        self.config.crashes_offered_until = Some(now);
        if self.host.persistence_enabled() && !self.is_first_start_modal_open() {
            // A failed save offers the same crash again at the next start,
            // which is better than not at all.
            let _ = self.host.save_config(&self.config);
        }
        self.overlays.crash_offer = crashes.first().map(|crash| CrashOffer {
            crash: crash.clone(),
            earlier: crashes.len() - 1,
        });
    }

    pub fn dismiss_crash_offer(&mut self) {
        self.overlays.crash_offer = None;
    }

    /// The crash report modal currently on screen, if any.
    pub fn crash_report(&self) -> Option<&Report> {
        self.modals.crash_report.as_ref()
    }

    /// Show what the report will say, before anything is sent.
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

    /// Open the filled-in form in the browser, copying any overflow crash log
    /// to the clipboard via [`crate::app::DesktopHost::copy_to_clipboard`]
    /// first.
    ///
    /// Both `modals.crash_report` and `overlays.crash_offer` stay open on
    /// clipboard or browser failure so the user can retry *Copy* or *Save to
    /// file*.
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

    /// Save the report into the reports folder, for sending some other way.
    pub fn save_crash_report(&mut self) {
        let Some(report) = &self.modals.crash_report else {
            return;
        };
        let dir = self.host.reports_dir();
        let path = dir.join(format!(
            "winmedic_crash_report_{}.txt",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        ));
        let written =
            crate::utils::fs_stats::write_atomic_no_follow(&path, report.preview().as_bytes());
        self.status_message = Some(match written {
            Ok(()) => format!("Crash report saved: {}", path.display()),
            Err(e) => format!("The crash report could not be saved: {e}"),
        });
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

    const OWN_CRASH: &[u8] =
        include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin");

    fn own_crash() -> Vec<EventRecord> {
        parse_events(&decode_output(OWN_CRASH))
    }

    fn a_day_after_it() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 13, 22, 0, 0).unwrap()
    }

    #[test]
    fn offer_deduplicates_respects_lookback_and_gates_sending() {
        // Newest crash is offered once and watermarked.
        let mut app = App::new();
        app.offer_crashes(&[], &own_crash(), a_day_after_it());
        let offer = app.overlays.crash_offer.clone().expect("crash offered");
        assert_eq!(
            offer.crash.summary,
            "Exception c0000409 in winmedic.exe+0x1035"
        );
        assert_eq!(offer.earlier, 0);
        assert_eq!(app.config.crashes_offered_until, Some(a_day_after_it()));

        app.dismiss_crash_offer();
        app.offer_crashes(
            &[],
            &own_crash(),
            a_day_after_it() + chrono::Duration::hours(1),
        );
        assert_eq!(app.overlays.crash_offer, None);

        // First look stops at FIRST_LOOK_BACK_DAYS.
        let mut old = App::new();
        old.offer_crashes(
            &[],
            &own_crash(),
            a_day_after_it() + chrono::Duration::days(FIRST_LOOK_BACK_DAYS),
        );
        assert_eq!(old.overlays.crash_offer, None);

        // Report is sent only after preview was opened; inert send clears modals.
        let mut send_app = App::new();
        assert_eq!(send_app.send_crash_report(), CrashSendOutcome::NoReport);
        send_app.offer_crashes(&[], &own_crash(), a_day_after_it());
        send_app.open_crash_report();
        assert!(
            send_app
                .crash_report()
                .unwrap()
                .preview()
                .contains("winmedic.exe+0x1035")
        );
        assert_eq!(send_app.send_crash_report(), CrashSendOutcome::Opened);
        assert!(send_app.crash_report().is_none() && send_app.overlays.crash_offer.is_none());
        assert!(send_app.status_message.is_some());

        // Refused issue URL leaves report open with the rejection reason.
        let host = RecordingHost::shared();
        host.set_issue_form_result(Err("URL rejected".to_string()));
        let mut refused = App::with_host(host);
        refused.offer_crashes(&[], &own_crash(), a_day_after_it());
        refused.open_crash_report();
        assert_eq!(
            refused.send_crash_report(),
            CrashSendOutcome::BrowserFailed("URL rejected".to_string())
        );
        assert!(refused.crash_report().is_some());
        assert!(refused.overlays.crash_offer.is_some());
        assert_eq!(refused.status_message.as_deref(), Some("URL rejected"));
    }

    #[test]
    fn send_crash_report_gates_modal_close_on_clipboard_result() {
        let dir = TempDir::new("crash_offer_clipboard_gate");
        let host = RecordingHost::shared();
        host.set_reports_dir(dir.path().to_path_buf());
        host.set_clipboard_result(Err("clipboard busy".to_string()));

        let mut app = App::with_host(host.clone());
        let oversized_log = "frame 0x1000 winmedic.exe\n".repeat(120);
        app.overlays.crash_offer = Some(CrashOffer {
            crash: Crash {
                when: a_day_after_it(),
                summary: "panic in diagnostic worker".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                windows: Some("Windows 11".to_string()),
                mode: Some("window".to_string()),
                log: oversized_log,
            },
            earlier: 0,
        });
        app.open_crash_report();
        let expected_paste = app
            .crash_report()
            .expect("modal open")
            .draft()
            .to_paste
            .expect("oversized log requires clipboard handoff");

        // Clipboard failure keeps modal and offer open with an error status so Copy/Save still work.
        assert_eq!(
            app.send_crash_report(),
            CrashSendOutcome::ClipboardFailed("clipboard busy".to_string())
        );
        assert_eq!(
            app.active_modal_kind(),
            Some(crate::app::ActiveModalKind::CrashReport)
        );
        assert!(app.crash_report().is_some());
        assert!(app.overlays.crash_offer.is_some());
        assert!(app.status_message.is_some());

        // User can still Save to file while the modal stays open after clipboard failure.
        app.save_crash_report();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(app.crash_report().is_some());

        // Once clipboard succeeds, sending copies the overflow log and closes modal + offer.
        host.set_clipboard_result(Ok(()));
        assert_eq!(
            app.send_crash_report(),
            CrashSendOutcome::OpenedWithClipboard
        );
        assert_eq!(
            host.copied_texts(),
            vec![expected_paste.clone(), expected_paste]
        );
        assert_eq!(app.active_modal_kind(), None);
        assert!(app.crash_report().is_none());
        assert!(app.overlays.crash_offer.is_none());
        assert!(app.status_message.is_some());
    }

    #[test]
    fn saved_report_matches_preview_and_bounded_log_caps_oversized_files() {
        let dir = TempDir::new("crash_offer");
        let host = RecordingHost::shared();
        host.set_reports_dir(dir.path().to_path_buf());

        let mut app = App::with_host(host);
        app.offer_crashes(&[], &own_crash(), a_day_after_it());
        app.open_crash_report();
        app.save_crash_report();

        let saved: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            std::fs::read_to_string(saved[0].path()).unwrap(),
            app.crash_report().unwrap().preview()
        );

        let log_path = dir.write_file(
            "oversized.log",
            vec![b'A'; (MAX_CRASH_LOG_BYTES as usize) + 64 * 1024],
        );
        let read = read_bounded_crash_log(&log_path).expect("capped read");
        assert_eq!(read.len(), MAX_CRASH_LOG_BYTES as usize);
    }

    #[tokio::test]
    async fn start_crash_check_routes_through_host_and_is_inert_by_default() {
        // Default App::new() probes inertly without spawning wevtutil or reading real logs.
        let mut inert_app = App::new();
        inert_app.start_crash_check();
        let event = tokio::time::timeout(Duration::from_secs(5), inert_app.bg_rx.recv())
            .await
            .expect("inert crash check completes")
            .unwrap();
        assert!(matches!(
            event,
            BackgroundEvent::CrashesFound { ref logs, ref events }
                if logs.is_empty() && events.is_empty()
        ));

        // RecordingHost supplies crash probe results through the same port.
        let host = RecordingHost::shared();
        host.set_crash_probe_result(Vec::new(), own_crash());
        let mut app = App::with_host(host.clone());
        app.start_crash_check();
        let event = tokio::time::timeout(Duration::from_secs(5), app.bg_rx.recv())
            .await
            .expect("recorded crash check completes")
            .unwrap();
        assert_eq!(host.crash_probe_calls(), 1);
        assert!(matches!(
            event,
            BackgroundEvent::CrashesFound { ref logs, ref events }
                if logs.is_empty() && events.len() == own_crash().len()
        ));
    }

    #[cfg(windows)]
    #[test]
    fn save_crash_report_rejects_ntfs_junction_reports_dir() {
        use std::os::windows::process::CommandExt;

        let root = TempDir::new("crash_offer_junc");
        let victim = root.create_dir("victim");
        let link = root.join("reports_link");

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&victim)
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");

        let host = RecordingHost::shared();
        host.set_reports_dir(link.clone());
        let mut app = App::with_host(host);
        app.offer_crashes(&[], &own_crash(), a_day_after_it());
        app.open_crash_report();
        app.save_crash_report();

        assert!(app.status_message.is_some());
        assert!(std::fs::read_dir(&victim).unwrap().next().is_none());

        std::fs::remove_dir(&link).unwrap();
    }
}
