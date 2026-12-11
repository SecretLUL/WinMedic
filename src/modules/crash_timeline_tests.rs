use super::*;
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::event_xml::parse_events;

// Captured on a German Windows 11; see tests/fixtures/README.md.
const WU: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const SERVICES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_service_installed_7045.bin");
const MSI: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_msi_installed_1033.bin");
const CRASHES: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_crashes_july.bin");

fn events(bytes: &[u8]) -> Vec<EventRecord> {
    parse_events(&decode_output_in(bytes, CodePage::Ansi))
}

fn at(time: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(time)
        .unwrap()
        .with_timezone(&Utc)
}

/// The first crash in the captured log: 26 July, 22:02 local time.
fn first_crash() -> DateTime<Utc> {
    events(CRASHES).iter().filter_map(logged_at).min().unwrap()
}

#[test]
fn the_first_crash_is_the_earliest_event() {
    assert_eq!(first_crash(), at("2026-07-26T20:02:01.0258131Z"));
    let logged = events(CRASHES).iter().filter_map(logged_at).collect();
    assert_eq!(first_of_series(logged), Some(first_crash()));
}

#[test]
fn one_crash_is_no_series() {
    assert_eq!(first_of_series(Vec::new()), None);
    let crash = at("2026-09-26T00:43:10Z");
    assert_eq!(first_of_series(vec![crash]), None);
    // Event 1001 and Kernel-Power 41 of the same start.
    let same = crash + TimeDelta::seconds(40);
    assert_eq!(first_of_series(vec![same, crash]), None);
    let next_day = crash + TimeDelta::days(1);
    assert_eq!(first_of_series(vec![next_day, same, crash]), Some(crash));
}

#[test]
fn store_apps_and_defender_signatures_are_not_changes() {
    let updates = updates(&events(WU));
    assert_eq!(updates.len(), 1, "{updates:?}");
    assert_eq!(
        updates[0].what,
        "Sicherheitsupdate für Microsoft Visual C++ 2010 Service Pack 1 Redistributable Package (KB2565063)"
    );
}

#[test]
fn a_driver_counts_at_its_first_install_only() {
    let drivers = new_drivers(&events(SERVICES));
    let names: Vec<&str> = drivers
        .iter()
        .map(|d| d.what.split(' ').next().unwrap())
        .collect();
    // Services that run an .exe are not drivers.
    assert!(!names.contains(&"Docker"), "{names:?}");
    let bedaisy = drivers
        .iter()
        .find(|d| d.what.starts_with("BEDaisy "))
        .unwrap();
    assert_eq!(
        bedaisy.what,
        r"BEDaisy (C:\Program Files (x86)\Common Files\BattlEye\BEDaisy.sys)"
    );
    // Registered again on the 26th, first installed on the 25th.
    assert!(bedaisy.when < at("2026-07-26T00:00:00Z"), "{bedaisy:?}");
    let magician = drivers
        .iter()
        .find(|d| d.what.starts_with("MagicianSataModeReader "))
        .unwrap();
    assert!(magician.when < week_before(first_crash()), "{magician:?}");
}

#[test]
fn a_program_counts_at_its_first_install_only() {
    let programs = new_programs(&events(MSI));
    let names: Vec<&str> = programs.iter().map(|p| p.what.as_str()).collect();
    assert!(names.contains(&"Paint.NET 5.1.12"), "{names:?}");
    assert!(
        names.contains(&"Microsoft Visual C++ 2010 x64 Redistributable - 10.0.40219"),
        "{names:?}"
    );
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "{names:?}");
}

#[test]
fn msi_install_requiring_reboot_status_3010_is_included() {
    let xml = concat!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>",
        "<System><Provider Name='MsiInstaller'/><EventID>1033</EventID>",
        "<TimeCreated SystemTime='2026-07-25T10:00:00.0000000Z'/></System>",
        "<EventData><Data>Chipset Driver</Data><Data>1.2.3</Data><Data>1033</Data><Data>3010</Data><Data>Vendor</Data></EventData>",
        "</Event>",
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>",
        "<System><Provider Name='MsiInstaller'/><EventID>1033</EventID>",
        "<TimeCreated SystemTime='2026-07-25T11:00:00.0000000Z'/></System>",
        "<EventData><Data>Failed App</Data><Data>9.9.9</Data><Data>1033</Data><Data>1603</Data><Data>Vendor</Data></EventData>",
        "</Event>",
    );
    let programs = new_programs(&parse_events(xml));
    assert_eq!(programs.len(), 1, "{programs:?}");
    assert_eq!(programs[0].what, "Chipset Driver 1.2.3");
}

#[test]
fn the_week_before_the_first_crash_is_laid_out() {
    let mut changes = updates(&events(WU));
    changes.extend(new_drivers(&events(SERVICES)));
    changes.extend(new_programs(&events(MSI)));
    let week = before(first_crash(), changes);

    assert!(week.len() <= MAX_CHANGES);
    assert!(week.windows(2).all(|pair| pair[0].when <= pair[1].when));
    assert!(week.iter().all(|c| c.when >= week_before(first_crash())));
    assert!(
        week.iter()
            .any(|c| c.kind == ChangeKind::Driver && c.what.starts_with("BEDaisy ")),
        "{week:#?}"
    );
    assert!(
        !week
            .iter()
            .any(|c| c.what.starts_with("MagicianSataModeReader ")),
        "{week:#?}"
    );
    // The last change before the crash: the Visual C++ update that
    // afternoon.
    assert_eq!(week.last().unwrap().kind, ChangeKind::Update, "{week:#?}");
}

#[test]
fn only_the_changes_closest_to_the_crash_are_kept() {
    let crash = at("2026-07-26T20:00:00Z");
    let changes: Vec<Change> = (0..15)
        .map(|hour| Change {
            when: crash - TimeDelta::hours(hour),
            kind: ChangeKind::Program,
            what: format!("program {hour}"),
        })
        .collect();
    let kept = before(crash, changes);
    assert_eq!(kept.len(), MAX_CHANGES);
    assert_eq!(kept.first().unwrap().what, "program 9");
    assert_eq!(kept.last().unwrap().what, "program 0");
}

// The restore points of the development PC, 249 to 255 on 8 and 9
// October; see tests/fixtures/README.md.
const POINTS: &str = include_str!("../../tests/fixtures/console/powershell_restore_points.txt");

fn points() -> Vec<RestorePoint> {
    crate::safety::restore_point::parse_restore_points(POINTS)
}

/// How the finding shows a time, in this machine's zone.
fn local(time: &str) -> String {
    at(time)
        .with_timezone(&Local)
        .format("%d %b %Y, %H:%M")
        .to_string()
}

fn a_change_before(crash: DateTime<Utc>) -> Vec<Change> {
    vec![Change {
        when: crash - TimeDelta::hours(30),
        kind: ChangeKind::Program,
        what: "Paint.NET 5.1.12".to_string(),
    }]
}

/// A series that began between point 253 (11:33 UTC) and 254 (15:38
/// UTC) names 253, with its time converted from the WMI date.
#[test]
fn the_newest_point_before_the_first_crash_is_named() {
    let crash = at("2026-10-09T14:02:01Z");
    let changes = a_change_before(crash);
    let point = point_before(crash, points(), &changes).expect("point 253");
    assert_eq!(point.sequence, 253);

    let issue = finding("crash_analysis", crash, &changes, Some(&point));
    let when = local("2026-10-09T11:33:42.770309Z");
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(
        issue.title,
        "1 change(s) in the week before the crashes began"
    );
    let details = &issue.technical_details;
    assert!(
        details.contains(&format!(
            "Restore point before it: {when}  WinMedic Auto-Restore Point (before repairs)"
        )),
        "{details}"
    );
    assert!(
        details.contains("Program installed: Paint.NET 5.1.12"),
        "{details}"
    );
    assert!(!details.contains("20261009113342"), "{details}");
    assert!(issue.description.contains("keeps personal files"));
    assert_eq!(
        issue.fix_steps,
        [
            ChangeKind::Program.undo().to_string(),
            format!(
                "Go back to before the crashes: System Restore (rstrui.exe) -> choose the point of {when}, \"WinMedic Auto-Restore Point (before repairs)\""
            ),
        ]
    );
}

/// Every point is younger than the first crash: none is named, and the
/// finding is the one without a point.
#[test]
fn no_point_before_the_first_crash_names_none() {
    let crash = at("2026-10-08T12:00:00Z");
    let changes = a_change_before(crash);
    assert_eq!(point_before(crash, points(), &changes), None);
    assert_eq!(point_before(crash, Vec::new(), &changes), None);

    let issue = finding("crash_analysis", crash, &changes, None);
    assert!(!issue.technical_details.contains("Restore point"));
    assert!(!issue.description.contains("restore point"));
    assert_eq!(issue.fix_steps, [ChangeKind::Program.undo().to_string()]);
}

/// With no change listed, a point from the week before the first crash
/// is still worth naming; an older one is not.
#[test]
fn without_changes_only_a_point_from_the_week_before_is_named() {
    let crash = at("2026-10-09T14:02:01Z");
    let point = point_before(crash, points(), &[]).expect("point 253");
    assert_eq!(point.sequence, 253);
    let issue = finding("crash_analysis", crash, &[], Some(&point));
    assert_eq!(issue.title, "A restore point from before the crashes began");
    assert!(issue.advice_only && !issue.is_selected);
    assert_eq!(issue.fix_steps.len(), 1);
    assert!(issue.fix_steps[0].contains("System Restore (rstrui.exe)"));

    // Point 255 is eleven days older than this crash.
    let later = at("2026-10-20T08:00:00Z");
    assert_eq!(point_before(later, points(), &[]), None);
    let named = point_before(later, points(), &a_change_before(later));
    assert_eq!(named.map(|p| p.sequence), Some(255));
}

/// A point whose time is no WMI date has no place in the order.
#[test]
fn a_point_without_a_time_is_never_named() {
    let mut all = points();
    all.extend(RestorePoint::parse("256 | Manual point | not a date"));
    assert_eq!(all.len(), 8);
    let crash = at("2026-10-20T08:00:00Z");
    let named = point_before(crash, all, &a_change_before(crash));
    assert_eq!(named.map(|p| p.sequence), Some(255));
}
