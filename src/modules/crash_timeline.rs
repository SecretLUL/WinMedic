//! Changes on the PC in the week before a crash series began.

use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::safety::restore_point::RestorePoint;
use crate::utils::event_xml::EventRecord;
use chrono::{DateTime, Local, TimeDelta, Utc};

pub const SERIES_DAYS: i64 = 30;
pub const WEEK_DAYS: i64 = 7;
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
    pub fn line(&self) -> String {
        format!(
            "{}  {}: {}",
            self.when.with_timezone(&Local).format("%d %b %H:%M"),
            self.kind.label(),
            self.what
        )
    }
}

/// Events closer than this belong to one crash (e.g. bugcheck 1001 + Kernel-Power 41).
pub const SAME_CRASH_MINUTES: i64 = 15;
pub const MIN_SERIES: usize = 2;

pub fn first_of_series(mut logged: Vec<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    logged.sort_unstable();
    let crashes = logged
        .windows(2)
        .filter(|pair| pair[1] - pair[0] > TimeDelta::minutes(SAME_CRASH_MINUTES))
        .count()
        + usize::from(!logged.is_empty());
    (crashes >= MIN_SERIES).then(|| logged[0])
}

pub fn week_before(first_crash: DateTime<Utc>) -> DateTime<Utc> {
    first_crash - TimeDelta::days(WEEK_DAYS)
}

/// Windows Update installs (event 19), excluding Store apps and Defender signatures.
pub fn updates(events: &[EventRecord]) -> Vec<Change> {
    events
        .iter()
        .filter(|e| e.provider == WU_PROVIDER && e.event_id == 19)
        .filter(|e| {
            e.data("serviceGuid")
                .is_none_or(|s| !s.eq_ignore_ascii_case(STORE_SERVICE))
        })
        .filter_map(|e| {
            let title = e.data("updateTitle")?;
            (!title.contains(DEFENDER_SIGNATURES)).then(|| {
                Some(Change {
                    when: logged_at(e)?,
                    kind: ChangeKind::Update,
                    what: title.to_string(),
                })
            })?
        })
        .collect()
}

/// Kernel `.sys` driver installs (event 7045), keeping each service's earliest event.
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
        let image = image.trim_matches('"');
        if !image.to_ascii_lowercase().ends_with(".sys") {
            continue;
        }
        let change = Change {
            when,
            kind: ChangeKind::Driver,
            what: format!("{name} ({image})"),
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
    drivers.into_iter().map(|(_, c)| c).collect()
}

/// MSI installs (event 1033, status 0 or 3010), keeping each name+version's earliest event.
pub fn new_programs(events: &[EventRecord]) -> Vec<Change> {
    let mut programs: Vec<Change> = Vec::new();
    for event in events
        .iter()
        .filter(|e| e.provider == MSI_PROVIDER && e.event_id == 1033)
    {
        let field = |at: usize| event.data.get(at).map(|(_, v)| v.as_str());
        let (Some(name), Some(version), Some("0" | "3010"), Some(when)) =
            (field(0), field(1), field(3), logged_at(event))
        else {
            continue;
        };
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        let what = if name.contains(version) {
            name
        } else {
            format!("{name} {version}")
        };
        match programs.iter_mut().find(|k| k.what == what) {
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

/// Newest restore point before `first_crash` (restricted to the prior week if no changes).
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
                .is_some_and(|t| t < first_crash && from.is_none_or(|f| t >= f))
        })
        .max_by_key(|p| (p.created, p.sequence))
}

/// Appends restore-point, change lines, and deduplicated undo steps to `details` and `steps`.
pub fn append_change_context(
    details: &mut Vec<String>,
    steps: &mut Vec<String>,
    changes: &[Change],
    point: Option<&RestorePoint>,
    indent: &str,
    restore_step: impl FnOnce(&str, &str) -> String,
) {
    let mut kinds: Vec<ChangeKind> = changes.iter().map(|c| c.kind).collect();
    kinds.sort_unstable();
    kinds.dedup();
    if let Some(rp) = point {
        let when = rp.time_in(&Local);
        details.push(format!(
            "{indent}Restore point before it: {when}  {}",
            rp.description
        ));
        steps.push(restore_step(&when, &rp.description));
    }
    details.extend(changes.iter().map(|c| format!("{indent}{}", c.line())));
    steps.extend(kinds.into_iter().map(|k| k.undo().to_string()));
}

pub fn finding(
    module_id: &str,
    first_crash: DateTime<Utc>,
    changes: &[Change],
    point: Option<&RestorePoint>,
) -> Issue {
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
    if let Some(point) = point {
        description.push_str(&format!(
            " A restore point from {} is older than the first crash. System Restore to it removes the programs, drivers and updates installed since, listed or not, and keeps personal files.",
            point.time_in(&Local)
        ));
    }
    let (mut details, mut steps) = (vec![format!("First crash: {first}")], Vec::new());
    append_change_context(
        &mut details,
        &mut steps,
        changes,
        point,
        "",
        |when, desc| {
            format!(
                "Go back to before the crashes: System Restore (rstrui.exe) -> choose the point of {when}, \"{desc}\""
            )
        },
    );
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
    .with_classified_metadata()
}

/// Changes in the week before `first_crash`, oldest first (capped to `MAX_CHANGES`).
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
