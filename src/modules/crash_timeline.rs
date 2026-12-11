//! What changed on the PC in the week before its crashes began.
//!
//! Crashes that start out of nowhere mostly start after something changed: an
//! update, a new driver, a new program. Windows logs all three, so the week
//! before the first crash can be laid out next to it. No log says which change
//! is to blame; the list is where to start. A restore point from before the
//! first crash takes back all of them at once, and what no log names.
//!
//! What decides is read from fields that are the same in every display
//! language: event ids, GUIDs, paths, a status number. Update titles and
//! program names are shown as Windows wrote them.

use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::safety::restore_point::RestorePoint;
use crate::utils::event_xml::EventRecord;
use chrono::{DateTime, Local, TimeDelta, Utc};

/// How far back the first crash of a series is looked for.
pub const SERIES_DAYS: i64 = 30;
/// How long before the first crash a change is listed.
pub const WEEK_DAYS: i64 = 7;
/// Listed at most: the ones closest to the crash.
const MAX_CHANGES: usize = 10;

pub use crate::utils::event_xml::{
    DEFENDER_SIGNATURES, MSI_PROVIDER, SCM_PROVIDER, STORE_SERVICE, WU_PROVIDER, logged_at,
    xpath_time,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangeKind {
    Update,
    Driver,
    Program,
}

impl ChangeKind {
    fn label(self) -> &'static str {
        match self {
            ChangeKind::Update => "Windows update",
            ChangeKind::Driver => "New driver",
            ChangeKind::Program => "Program installed",
        }
    }

    /// How to undo a change of this kind.
    pub fn undo(self) -> &'static str {
        match self {
            ChangeKind::Update => {
                "Uninstall an update: Settings -> Windows Update -> Update history -> Uninstall updates"
            }
            ChangeKind::Driver => {
                "Remove a new driver with the program that brought it: Settings -> Apps -> Installed apps"
            }
            ChangeKind::Program => "Uninstall a program: Settings -> Apps -> Installed apps",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub when: DateTime<Utc>,
    pub kind: ChangeKind,
    pub what: String,
}

impl Change {
    /// `25 Jul 23:59  New driver: BEDaisy (C:\...\BEDaisy.sys)`, local time.
    pub fn line(&self) -> String {
        format!(
            "{}  {}: {}",
            self.when.with_timezone(&Local).format("%d %b %H:%M"),
            self.kind.label(),
            self.what
        )
    }
}

/// Crash events closer together than this are one crash: a bugcheck logs its
/// event 1001 and a Kernel-Power 41 at the same start.
pub const SAME_CRASH_MINUTES: i64 = 15;
/// A series takes at least this many crashes. One unexpected shutdown, a
/// power cut say, starts none.
pub const MIN_SERIES: usize = 2;

/// The first crash of a series among the times crash events were logged, or
/// `None` when they make fewer than [`MIN_SERIES`] crashes.
pub fn first_of_series(mut logged: Vec<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    logged.sort_unstable();
    let crashes = logged
        .windows(2)
        .filter(|pair| pair[1] - pair[0] > TimeDelta::minutes(SAME_CRASH_MINUTES))
        .count()
        + usize::from(!logged.is_empty());
    (crashes >= MIN_SERIES).then(|| logged[0])
}

/// Where the week before `first_crash` starts.
pub fn week_before(first_crash: DateTime<Utc>) -> DateTime<Utc> {
    first_crash - TimeDelta::days(WEEK_DAYS)
}

/// Updates Windows Update installed (event 19), without the Store's apps and
/// Defender's signatures.
pub fn updates(events: &[EventRecord]) -> Vec<Change> {
    events
        .iter()
        .filter(|e| e.provider == WU_PROVIDER && e.event_id == 19)
        .filter(|e| {
            e.data("serviceGuid")
                .is_none_or(|service| !service.eq_ignore_ascii_case(STORE_SERVICE))
        })
        .filter_map(|e| {
            let title = e.data("updateTitle")?;
            if title.contains(DEFENDER_SIGNATURES) {
                return None;
            }
            Some(Change {
                when: logged_at(e)?,
                kind: ChangeKind::Update,
                what: title.to_string(),
            })
        })
        .collect()
}

/// Kernel drivers (a service whose image is a `.sys` file, event 7045), each
/// at its first install.
///
/// Tools that load a driver while they run register it again on every start,
/// so only the first event of a service is a change. `events` has to reach
/// back further than the week for that to be known.
pub fn new_drivers(events: &[EventRecord]) -> Vec<Change> {
    let mut drivers: Vec<(String, Change)> = Vec::new();
    for event in events
        .iter()
        .filter(|e| e.provider == SCM_PROVIDER && e.event_id == 7045)
    {
        let (Some(name), Some(image), Some(when)) = (
            event.data("ServiceName"),
            event.data("ImagePath"),
            logged_at(event),
        ) else {
            continue;
        };
        if !image
            .trim_matches('"')
            .to_ascii_lowercase()
            .ends_with(".sys")
        {
            continue;
        }
        let change = Change {
            when,
            kind: ChangeKind::Driver,
            what: format!("{name} ({})", image.trim_matches('"')),
        };
        match drivers
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            Some((_, first)) if first.when <= when => {}
            Some((_, first)) => *first = change,
            None => drivers.push((name.to_string(), change)),
        }
    }
    drivers.into_iter().map(|(_, change)| change).collect()
}

/// Programs Windows Installer installed (event 1033 with status 0 or 3010
/// `ERROR_SUCCESS_REBOOT_REQUIRED`), each name and version at its first
/// install. Its fields have no names: product, version, language, status,
/// manufacturer.
pub fn new_programs(events: &[EventRecord]) -> Vec<Change> {
    let mut programs: Vec<Change> = Vec::new();
    for event in events
        .iter()
        .filter(|e| e.provider == MSI_PROVIDER && e.event_id == 1033)
    {
        let field = |at: usize| event.data.get(at).map(|(_, value)| value.as_str());
        let (Some(name), Some(version), Some("0" | "3010"), Some(when)) =
            (field(0), field(1), field(3), logged_at(event))
        else {
            continue;
        };
        // "Microsoft Visual C++ 2010  x64 Redistributable - 10.0.40219"
        // carries its version already, and a double space.
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        let what = if name.contains(version) {
            name
        } else {
            format!("{name} {version}")
        };
        match programs.iter_mut().find(|known| known.what == what) {
            Some(first) if first.when <= when => {}
            Some(first) => first.when = when,
            None => programs.push(Change {
                when,
                kind: ChangeKind::Program,
                what,
            }),
        }
    }
    programs
}

/// The restore point the timeline names: the newest one made before the
/// first crash. System Restore to it takes back every change since, the
/// listed ones and those no log names. With no change listed, only a point
/// from the week before the first crash is named: an older one would take
/// back weeks of changes nothing points at.
pub fn point_before(
    first_crash: DateTime<Utc>,
    points: Vec<RestorePoint>,
    changes: &[Change],
) -> Option<RestorePoint> {
    let from = changes.is_empty().then(|| week_before(first_crash));
    points
        .into_iter()
        .filter(|p| {
            p.created
                .is_some_and(|t| t < first_crash && from.is_none_or(|from| t >= from))
        })
        .max_by_key(|p| (p.created, p.sequence))
}

/// The finding that lays the week out, and names the restore point from
/// before it. Advice: which change to undo, and whether to go back to the
/// point, is the user's call.
pub fn finding(
    module_id: &str,
    first_crash: DateTime<Utc>,
    changes: &[Change],
    point: Option<&RestorePoint>,
) -> Issue {
    let mut kinds: Vec<ChangeKind> = changes.iter().map(|c| c.kind).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let first = first_crash.with_timezone(&Local).format("%d %b %Y, %H:%M");
    let (title, mut description, fix) = if changes.is_empty() {
        (
            "A restore point from before the crashes began".to_string(),
            format!(
                "The first crash of the last {SERIES_DAYS} days was on {first}. The event logs name no change in the week before it."
            ),
            "Go back to the restore point and see whether the crashes stop",
        )
    } else {
        (
            format!(
                "{} change(s) in the week before the crashes began",
                changes.len()
            ),
            format!(
                "The first crash of the last {SERIES_DAYS} days was on {first}. In the week before it, Windows installed what the details list. Crashes that start after a change often come from it; undoing the change is the quickest test."
            ),
            "Undo the change that fits best and see whether the crashes stop",
        )
    };
    let mut details = vec![format!("First crash: {first}")];
    let mut steps: Vec<String> = kinds.into_iter().map(|k| k.undo().to_string()).collect();
    if let Some(point) = point {
        let when = point.time_in(&Local);
        // Microsoft: System Restore reverts system files, registry settings
        // and installed programs, without affecting personal files.
        description.push_str(&format!(
            " A restore point from {when} is older than the first crash. System Restore to it removes the programs, drivers and updates installed since, listed or not, and keeps personal files."
        ));
        details.push(format!(
            "Restore point before it: {when}  {}",
            point.description
        ));
        steps.push(format!(
            "Go back to before the crashes: System Restore (rstrui.exe) -> choose the point of {when}, \"{}\"",
            point.description
        ));
    }
    details.extend(changes.iter().map(Change::line));
    Issue::new(
        "crash_what_changed",
        module_id,
        title,
        "Hardware & Stability",
        Severity::Info,
        RiskScore::Low,
        description,
        details.join("\n"),
        fix,
        steps,
    )
    .with_advice_only()
}

/// The changes in the week before `first_crash`, oldest first; the ten
/// closest to it when there are more.
pub fn before(first_crash: DateTime<Utc>, mut changes: Vec<Change>) -> Vec<Change> {
    let from = week_before(first_crash);
    changes.retain(|c| c.when >= from && c.when <= first_crash);
    changes.sort_by_key(|c| c.when);
    let excess = changes.len().saturating_sub(MAX_CHANGES);
    changes.drain(..excess);
    changes
}

#[cfg(test)]
#[path = "crash_timeline_tests.rs"]
mod tests;
