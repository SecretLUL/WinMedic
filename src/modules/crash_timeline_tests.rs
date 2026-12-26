use super::*;
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::event_xml::parse_events;

const WU: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const SERVICES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_service_installed_7045.bin");
const MSI: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_msi_installed_1033.bin");
const CRASHES: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_crashes_july.bin");
const POINTS: &str = include_str!("../../tests/fixtures/console/powershell_restore_points.txt");

fn events(bytes: &[u8]) -> Vec<EventRecord> {
    parse_events(&decode_output_in(bytes, CodePage::Ansi))
}
fn at(time: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(time)
        .unwrap()
        .with_timezone(&Utc)
}
fn points() -> Vec<RestorePoint> {
    crate::safety::restore_point::parse_restore_points(POINTS)
}
fn one_change(crash: DateTime<Utc>) -> Vec<Change> {
    vec![Change {
        when: crash - TimeDelta::hours(30),
        kind: ChangeKind::Program,
        what: "Paint.NET 5.1.12".into(),
    }]
}

#[test]
fn series_detection_and_event_filters() {
    let fc = events(CRASHES).iter().filter_map(logged_at).min().unwrap();
    assert_eq!(fc, at("2026-07-26T20:02:01.0258131Z"));
    let logged = events(CRASHES).iter().filter_map(logged_at).collect();
    assert_eq!(first_of_series(logged), Some(fc));

    // Single crash or paired 1001 + KP41 is not a series.
    let c = at("2026-09-26T00:43:10Z");
    assert_eq!(first_of_series(vec![]), None);
    assert_eq!(first_of_series(vec![c + TimeDelta::seconds(40), c]), None);
    assert_eq!(first_of_series(vec![c + TimeDelta::days(1), c]), Some(c));

    assert_eq!(updates(&events(WU)).len(), 1);
    let drivers = new_drivers(&events(SERVICES));
    assert!(!drivers.iter().any(|d| d.what.starts_with("Docker ")));
    assert!(drivers.iter().any(|d| d.what.starts_with("BEDaisy ")));
    let programs = new_programs(&events(MSI));
    assert!(programs.iter().any(|p| p.what == "Paint.NET 5.1.12"));

    // MSI status 3010 (reboot required) included; 1603 (failed) excluded.
    let xml = "<Event xmlns='x'><System><Provider Name='MsiInstaller'/><EventID>1033</EventID><TimeCreated SystemTime='2026-07-25T10:00:00Z'/></System><EventData><Data>Chip</Data><Data>1.0</Data><Data>1033</Data><Data>3010</Data><Data>V</Data></EventData></Event>\
               <Event xmlns='x'><System><Provider Name='MsiInstaller'/><EventID>1033</EventID><TimeCreated SystemTime='2026-07-25T11:00:00Z'/></System><EventData><Data>Bad</Data><Data>9</Data><Data>1033</Data><Data>1603</Data><Data>V</Data></EventData></Event>";
    let msi = new_programs(&parse_events(xml));
    assert_eq!(msi.len(), 1);
    assert_eq!(msi[0].what, "Chip 1.0");
}

#[test]
fn timeline_window_and_cap() {
    let crash = at("2026-07-26T20:00:00Z");
    let many = (0..15)
        .map(|h| Change {
            when: crash - TimeDelta::hours(h),
            kind: ChangeKind::Program,
            what: format!("p{h}"),
        })
        .collect();
    let kept = before(crash, many);
    assert_eq!(kept.len(), MAX_CHANGES);
    assert_eq!(kept[0].what, "p9");
    assert_eq!(kept[kept.len() - 1].what, "p0");
}

#[test]
fn restore_point_selection_and_missing_date_guard() {
    let crash = at("2026-10-09T14:02:01Z");
    let changes = one_change(crash);
    let point = point_before(crash, points(), &changes).unwrap();
    assert_eq!(point.sequence, 253);

    let issue = finding("crash_analysis", crash, &changes, Some(&point));
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(issue.fix_steps.len(), 2);

    let early = at("2026-10-08T12:00:00Z");
    assert_eq!(point_before(early, points(), &one_change(early)), None);
    let later = at("2026-10-20T08:00:00Z");
    assert_eq!(point_before(later, points(), &[]), None);
    let mut all = points();
    all.extend(RestorePoint::parse("256 | Manual | not a date"));
    let named = point_before(later, all, &one_change(later));
    assert_eq!(named.map(|p| p.sequence), Some(255));
}
