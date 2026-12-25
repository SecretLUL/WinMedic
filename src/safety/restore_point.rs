use crate::safety::reg_backup::MACHINE_KEY;
use crate::utils::cmd::{ps_single_quoted, run_powershell};
use chrono::{DateTime, FixedOffset, Local, NaiveDate, TimeZone, Utc};
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

/// Marker prefix printed by the checkpoint script to avoid matching localized text.
const RESULT_MARKER: &str = "WINMEDIC_RP:";

/// Outcome of a restore point request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestorePointOutcome {
    Created,
    /// Windows declined to create a new point despite lifting the 24h throttle.
    Throttled,
    /// Checkpoint did not fail, but reading back the list failed (usually missing privileges).
    Unverified,
    Failed(String),
    /// Inert service was used; Windows was never asked.
    NotRequested,
}

impl RestorePointOutcome {
    /// Only a confirmed new restore point counts as protection.
    pub fn is_protected(&self) -> bool {
        matches!(self, Self::Created)
    }

    pub fn message(&self) -> String {
        match self {
            Self::Created => "A VSS restore point was created.".to_string(),
            Self::NotRequested => "No restore point was requested: this engine was built \
                 without access to Windows System Restore."
                .to_string(),
            Self::Throttled => "Windows did not create a new restore point, although WinMedic \
                 lifted the once-a-day limit for it. A recent point exists, but it does \
                 not capture the state immediately before this repair."
                .to_string(),
            Self::Unverified => "The restore point could not be confirmed: the list of restore \
                 points was unreadable (missing Administrator privileges?). Whether \
                 a point exists is unknown."
                .to_string(),
            Self::Failed(err) => {
                format!("Restore point failed: {}", err)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RestorePointResult {
    pub success: bool,
    pub outcome: RestorePointOutcome,
    pub description: String,
    pub message: String,
}

impl RestorePointResult {
    fn from_outcome(description: &str, outcome: RestorePointOutcome) -> Self {
        Self {
            success: outcome.is_protected(),
            message: outcome.message(),
            outcome,
            description: description.to_string(),
        }
    }

    /// Message plus rounded elapsed seconds; omitted for [`RestorePointOutcome::NotRequested`].
    pub fn audit_details(&self, took: Duration) -> String {
        if self.outcome == RestorePointOutcome::NotRequested {
            return self.message.clone();
        }
        format!("{} ({:.0} s)", self.message, took.as_secs_f64().round())
    }
}

/// Map the script's marker line onto an outcome.
pub fn parse_checkpoint_output(output: &str) -> RestorePointOutcome {
    let marker = output
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix(RESULT_MARKER));

    match marker {
        Some("CREATED") => RestorePointOutcome::Created,
        Some("THROTTLED") => RestorePointOutcome::Throttled,
        Some("UNVERIFIED") => RestorePointOutcome::Unverified,
        Some(rest) if rest.starts_with("SEQ:") => {
            let mut readings = rest["SEQ:".len()..].split(':').map(NewestPoint::parse);
            match (readings.next().flatten(), readings.next().flatten()) {
                (Some(before), Some(after)) => checkpoint_outcome(before, after),
                _ => RestorePointOutcome::Failed(format!("unreadable result: {rest}")),
            }
        }
        Some(rest) => {
            let detail = rest.strip_prefix("ERROR:").unwrap_or(rest).trim();
            let detail = if detail.is_empty() {
                "unknown error".to_string()
            } else {
                detail.to_string()
            };
            RestorePointOutcome::Failed(detail)
        }
        // No marker at all means the script did not run to completion.
        None => {
            let tail = output.trim();
            let detail = if tail.is_empty() {
                "PowerShell produced no output".to_string()
            } else {
                tail.lines().next_back().unwrap_or(tail).trim().to_string()
            };
            RestorePointOutcome::Failed(detail)
        }
    }
}

/// What the newest restore point's sequence number was, before or after the
/// checkpoint, as the script prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewestPoint {
    /// The list was read and holds this one.
    Number(u32),
    /// The list was read and is empty.
    None,
    /// The list could not be read.
    Unreadable,
}

impl NewestPoint {
    fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "NONE" => Some(Self::None),
            "UNREADABLE" => Some(Self::Unreadable),
            number => number.parse().ok().map(Self::Number),
        }
    }
}

/// Compare pre- and post-checkpoint sequence readings; unreadable reads never confirm creation.
fn checkpoint_outcome(before: NewestPoint, after: NewestPoint) -> RestorePointOutcome {
    use NewestPoint::{None, Number, Unreadable};
    match (before, after) {
        (Unreadable, _) | (_, Unreadable) | (Number(_), None) => RestorePointOutcome::Unverified,
        (None, Number(_)) => RestorePointOutcome::Created,
        (Number(before), Number(after)) if after > before => RestorePointOutcome::Created,
        (Number(_), Number(_)) => RestorePointOutcome::Throttled,
        (None, None) => RestorePointOutcome::Failed(
            "Windows created no restore point, and there is none from before".to_string(),
        ),
    }
}

fn checkpoint_script(description: &str) -> String {
    format!(
        r#"
        function Get-MaxSeq {{
            try {{
                $points = Get-ComputerRestorePoint -ErrorAction Stop
                if ($null -eq $points) {{ return 'NONE' }}
                $max = ($points | Measure-Object -Maximum -Property SequenceNumber).Maximum
                if ($null -eq $max) {{ return 'NONE' }}
                return [string][int]$max
            }} catch {{ return 'UNREADABLE' }}
        }}

        try {{
            $before = Get-MaxSeq
            # Turns System Protection on for the system drive if it is off.
            Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
            # Windows reports its 24h rate limit as a *warning*, not an error,
            # so -WarningAction SilentlyContinue lets throttling fall through
            # to the sequence-number comparison, while -ErrorAction Stop turns
            # real VSS / SRService / GPO / shadow-storage errors into catchable
            # exceptions instead of misreporting them as Throttled.
            Checkpoint-Computer -Description {} -RestorePointType 'MODIFY_SETTINGS' -WarningAction SilentlyContinue -ErrorAction Stop
            $after = Get-MaxSeq
            "{}SEQ:" + $before + ":" + $after
        }} catch {{
            "{}ERROR:" + $_.Exception.Message
        }}
        "#,
        ps_single_quoted(description),
        RESULT_MARKER,
        RESULT_MARKER
    )
}

/// The key Windows reads its restore point limit from.
const SYSTEM_RESTORE_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";

/// Minutes that have to pass between two restore points; absent means 1440.
const CREATION_FREQUENCY: &str = "SystemRestorePointCreationFrequency";

/// Under [`MACHINE_KEY`]: what [`CREATION_FREQUENCY`] was before WinMedic set
/// it to 0, a number or [`NOT_SET`], for as long as it is 0.
const FREQUENCY_BEFORE: &str = "RestorePointFrequencyBefore";

/// [`FREQUENCY_BEFORE`] for a value that was not there.
const NOT_SET: &str = "not set";

/// Persists the prior 24h throttle value so drop or next startup restores it even after a crash.
struct DailyLimit {
    /// [`SYSTEM_RESTORE_KEY`].
    limit: RegKey,
    /// [`MACHINE_KEY`].
    note: RegKey,
}

impl DailyLimit {
    /// The limit of this Windows. `None` when a key cannot be opened; the
    /// note's key is made only when `create_note` says so.
    fn of_this_windows(create_note: bool) -> Option<Self> {
        let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
        let note = if create_note {
            crate::utils::acl::create_admin_only_key(MACHINE_KEY).ok()?
        } else {
            machine
                .open_subkey_with_flags(MACHINE_KEY, KEY_READ | KEY_WRITE)
                .ok()?
        };
        let limit = machine
            .open_subkey_with_flags(SYSTEM_RESTORE_KEY, KEY_READ | KEY_WRITE)
            .ok()?;
        Some(Self { limit, note })
    }

    /// Note the limit and set it to 0. A note that is there already is from a
    /// run that never put the limit back: it holds the real old value, and
    /// the 0 in the registry is that run's.
    #[cfg(test)]
    fn lift(self) -> std::io::Result<LiftedLimit> {
        if self.note.get_value::<String, _>(FREQUENCY_BEFORE).is_err() {
            let before = match self.limit.get_value::<u32, _>(CREATION_FREQUENCY) {
                Ok(minutes) => minutes.to_string(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => NOT_SET.to_string(),
                Err(e) => return Err(e),
            };
            self.note.set_value(FREQUENCY_BEFORE, &before)?;
        }
        let lifted = LiftedLimit {
            limit: self,
            _lock: None,
        };
        lifted.limit.limit.set_value(CREATION_FREQUENCY, &0u32)?;
        Ok(lifted)
    }

    /// Put the limit back as the note says, and drop the note. Nothing
    /// happens without a note.
    fn put_back(&self) -> std::io::Result<()> {
        let Ok(before) = self.note.get_value::<String, _>(FREQUENCY_BEFORE) else {
            return Ok(());
        };
        match before.parse::<u32>() {
            Ok(minutes) => self.limit.set_value(CREATION_FREQUENCY, &minutes)?,
            Err(_) => match self.limit.delete_value(CREATION_FREQUENCY) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            },
        }
        self.note.delete_value(FREQUENCY_BEFORE)
    }
}

/// Exclusive cross-process lock file inside `%ProgramData%\WinMedic` held
/// while a WinMedic process has lifted `SystemRestorePointCreationFrequency`.
///
/// Uses an exclusive file handle (`share_mode(0)` + `FILE_FLAG_DELETE_ON_CLOSE`
/// on Windows) rather than a Win32 mutex so it has no thread affinity across
/// Tokio `.await` points while still being released automatically by the OS
/// kernel if the process terminates unexpectedly.
const LIMIT_LOCK_FILE_NAME: &str = ".restore_point_limit.lock";

struct LimitLock {
    _dir: crate::utils::acl::PinnedDir,
    _file: std::fs::File,
}

impl LimitLock {
    /// Non-blocking attempt to acquire the restore-point limit lock in `dir`.
    /// Returns `None` if another WinMedic process currently holds the lock, or
    /// if `dir` (or any ancestor) is a link/junction or fails the admin-only
    /// ACL check when `require_admin_acl` is true.
    fn try_acquire_in(dir: &std::path::Path, require_admin_acl: bool) -> Option<Self> {
        let pinned_dir = crate::utils::acl::pin_dir(
            dir,
            true,
            crate::utils::acl::DirAccess::AdminOnly,
            require_admin_acl,
        )
        .ok()?;

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true);
        #[cfg(windows)]
        let extra_flags = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
            opts.share_mode(0);
            FILE_FLAG_DELETE_ON_CLOSE
        };
        #[cfg(not(windows))]
        let extra_flags = 0u32;

        let file = pinned_dir
            .open_file(
                std::ffi::OsStr::new(LIMIT_LOCK_FILE_NAME),
                &mut opts,
                extra_flags,
                false,
            )
            .ok()?;

        Some(Self {
            _dir: pinned_dir,
            _file: file,
        })
    }
}

fn default_limit_lock_dir() -> std::path::PathBuf {
    crate::safety::reg_backup::program_data().join("WinMedic")
}

/// The limit while it is lifted; dropped, it is put back before releasing the
/// cross-process lock.
struct LiftedLimit {
    limit: DailyLimit,
    _lock: Option<LimitLock>,
}

impl Drop for LiftedLimit {
    fn drop(&mut self) {
        let _ = self.limit.put_back();
    }
}

impl DailyLimit {
    /// Note the limit and set it to 0 while holding `lock` so concurrent
    /// WinMedic startups (`put_back_daily_limit`) will not restore the throttle
    /// mid-checkpoint.
    fn lift_with_lock(self, lock: LimitLock) -> std::io::Result<LiftedLimit> {
        if self.note.get_value::<String, _>(FREQUENCY_BEFORE).is_err() {
            let before = match self.limit.get_value::<u32, _>(CREATION_FREQUENCY) {
                Ok(minutes) => minutes.to_string(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => NOT_SET.to_string(),
                Err(e) => return Err(e),
            };
            self.note.set_value(FREQUENCY_BEFORE, &before)?;
        }
        let lifted = LiftedLimit {
            limit: self,
            _lock: Some(lock),
        };
        lifted.limit.limit.set_value(CREATION_FREQUENCY, &0u32)?;
        Ok(lifted)
    }

    fn has_note(&self) -> bool {
        self.note.get_value::<String, _>(FREQUENCY_BEFORE).is_ok()
    }
}

/// Restore the daily limit if a stale note is present AND no other WinMedic
/// process currently holds the restore-point limit lock in `lock_dir`.
fn put_back_if_unlocked(
    lock_dir: &std::path::Path,
    require_admin_acl: bool,
    open_limit: impl FnOnce() -> Option<DailyLimit>,
) {
    let Some(limit) = open_limit() else {
        return;
    };
    if !limit.has_note() {
        return;
    }
    let Some(_lock) = LimitLock::try_acquire_in(lock_dir, require_admin_acl) else {
        // Another WinMedic process is actively creating a restore point (or the
        // lock folder is not trustworthy): do not sabotage its lifted limit.
        return;
    };
    let _ = limit.put_back();
}

/// Put Windows' once-a-day limit for restore points back if an earlier
/// WinMedic was ended while it had it lifted. For the start of the program;
/// see `DailyLimit`.
///
/// Skips restoring the limit if another WinMedic instance currently holds the
/// cross-process restore-point lock (e.g. a GUI repair running concurrently
/// with `winmedic --scan`).
pub fn put_back_daily_limit() {
    let lock_dir = default_limit_lock_dir();
    put_back_if_unlocked(&lock_dir, true, || DailyLimit::of_this_windows(false));
}

/// Create a Windows System Restore Point (VSS Checkpoint).
///
/// Verifies that a restore point was really added instead of trusting the exit
/// status, because Windows silently declines to create one if another was made
/// within the last 24 hours.
///
/// Deliberately private: the only way to reach it is through
/// [`RestorePointService::real`], so a caller cannot create a restore point on
/// the machine running the code without saying so out loud.
async fn create_system_restore_point(description: &str) -> RestorePointResult {
    let script = checkpoint_script(description);
    // Hold the cross-process lock for the entire duration of the frequency
    // override + Checkpoint-Computer call so another WinMedic instance starting
    // up (`put_back_daily_limit`) cannot restore the 24h throttle mid-flight.
    let lock_dir = default_limit_lock_dir();
    let _lifted = LimitLock::try_acquire_in(&lock_dir, true).and_then(|lock| {
        DailyLimit::of_this_windows(true).and_then(|l| l.lift_with_lock(lock).ok())
    });

    match run_powershell(&script, Duration::from_secs(180)).await {
        Ok(out) => {
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            RestorePointResult::from_outcome(description, parse_checkpoint_output(&combined))
        }
        Err(e) => RestorePointResult::from_outcome(
            description,
            RestorePointOutcome::Failed(format!("PowerShell could not be run: {}", e)),
        ),
    }
}

/// A boxed future, so the service below can stay a plain function pointer and
/// therefore stay `Copy` — the engine and the app pass it around by value.
type RestorePointFuture = Pin<Box<dyn Future<Output = RestorePointResult> + Send>>;

/// Where a repair run's pre-repair restore point comes from.
///
/// The one thing `run_repairs` does to the machine before any module gets a
/// turn is ask Windows for a checkpoint, and `Checkpoint-Computer` is not
/// something a test run should ever trigger on the developer's own PC. So this
/// follows the same shape as the `CommandRunner`, `CleanerPaths` and
/// `DesktopHost` seams: [`Default`] is the *inert* implementation, and the
/// real one is installed explicitly by the entry points via
/// [`RestorePointService::real`].
#[derive(Debug, Clone, Copy)]
pub struct RestorePointService {
    checkpoint: fn(String) -> RestorePointFuture,
    /// Whether `checkpoint` really talks to Windows.
    ///
    /// Carried as data so a guard test can assert that an engine is inert
    /// *without* invoking it — invoking it is exactly what such a test must
    /// never do.
    live: bool,
}

impl RestorePointService {
    /// The real thing: runs `Checkpoint-Computer` on this machine.
    pub fn real() -> Self {
        fn checkpoint(description: String) -> RestorePointFuture {
            Box::pin(async move { create_system_restore_point(&description).await })
        }
        Self {
            checkpoint,
            live: true,
        }
    }

    /// Reports [`RestorePointOutcome::NotRequested`] without touching Windows.
    /// The default.
    pub fn inert() -> Self {
        fn checkpoint(description: String) -> RestorePointFuture {
            Box::pin(std::future::ready(RestorePointResult::from_outcome(
                &description,
                RestorePointOutcome::NotRequested,
            )))
        }
        Self {
            checkpoint,
            live: false,
        }
    }

    /// Reports [`RestorePointOutcome::Created`] without touching Windows:
    /// what a run looks like after Windows created the point.
    #[cfg(test)]
    pub(crate) fn created() -> Self {
        fn checkpoint(description: String) -> RestorePointFuture {
            Box::pin(std::future::ready(RestorePointResult::from_outcome(
                &description,
                RestorePointOutcome::Created,
            )))
        }
        Self {
            checkpoint,
            live: false,
        }
    }

    /// Reports [`RestorePointOutcome::Throttled`] without touching Windows:
    /// a request Windows answered without a new point.
    #[cfg(test)]
    pub(crate) fn declined() -> Self {
        fn checkpoint(description: String) -> RestorePointFuture {
            Box::pin(std::future::ready(RestorePointResult::from_outcome(
                &description,
                RestorePointOutcome::Throttled,
            )))
        }
        Self {
            checkpoint,
            live: false,
        }
    }

    /// Never completes: for testing cancellation while a slow VSS checkpoint
    /// is in flight.
    #[cfg(test)]
    pub(crate) fn pending() -> Self {
        fn checkpoint(_description: String) -> RestorePointFuture {
            Box::pin(std::future::pending())
        }
        Self {
            checkpoint,
            live: false,
        }
    }

    /// Whether [`Self::create`] reaches the real Windows System Restore.
    pub fn is_live(&self) -> bool {
        self.live
    }

    pub async fn create(&self, description: &str) -> RestorePointResult {
        (self.checkpoint)(description.to_string()).await
    }
}

impl Default for RestorePointService {
    fn default() -> Self {
        Self::inert()
    }
}

/// Lists the restore points one per line, `<SequenceNumber> | <Description>
/// | <CreationTime>`. `CreationTime` is a WMI date string, and interpolated it
/// stays one (`20261009201051.313055-000`); Rust converts it, see
/// [`parse_wmi_datetime`]. Needs Administrator. Settings and the crash
/// timeline both read it.
pub const LIST_SCRIPT: &str = r#"
        Get-ComputerRestorePoint | Select-Object -Property SequenceNumber, Description, CreationTime | ForEach-Object {
            "$($_.SequenceNumber) | $($_.Description) | $($_.CreationTime)"
        }
    "#;

/// How a restore point's time is shown: `09 Oct 2026, 22:10`.
const TIME_FORMAT: &str = "%d %b %Y, %H:%M";

/// A WMI date, `yyyymmddHHMMSS.mmmmmmsUUU`: the time where it was taken,
/// then the sign and the minutes that zone is ahead of UTC (`-000` is UTC,
/// `+120` two hours ahead). `None` for anything else, such as the asterisks
/// WMI writes for fields it leaves out.
pub fn parse_wmi_datetime(text: &str) -> Option<DateTime<Utc>> {
    let text = text.trim();
    if text.len() != 25 || !text.is_ascii() || &text[14..15] != "." {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u32> {
        let digits = &text[from..to];
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    };
    let local = NaiveDate::from_ymd_opt(number(0, 4)? as i32, number(4, 6)?, number(6, 8)?)?
        .and_hms_micro_opt(
            number(8, 10)?,
            number(10, 12)?,
            number(12, 14)?,
            number(15, 21)?,
        )?;
    let minutes = number(22, 25)? as i32;
    let ahead = match &text[21..22] {
        "+" => minutes,
        "-" => -minutes,
        _ => return None,
    };
    FixedOffset::east_opt(ahead * 60)?
        .from_local_datetime(&local)
        .single()
        .map(|t| t.with_timezone(&Utc))
}

/// One line of [`LIST_SCRIPT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePoint {
    pub sequence: u32,
    pub description: String,
    /// `None` when `CreationTime` was no WMI date.
    pub created: Option<DateTime<Utc>>,
    /// `CreationTime` as Windows wrote it.
    creation_time: String,
}

impl RestorePoint {
    /// `None` for a line that is not `<number> | <description> | <time>`. A
    /// description may itself contain ` | `, so the number is split off the
    /// front and the time off the back.
    pub fn parse(line: &str) -> Option<Self> {
        let (sequence, rest) = line.trim().split_once(" | ")?;
        let (description, creation_time) = rest.rsplit_once(" | ")?;
        Some(Self {
            sequence: sequence.trim().parse().ok()?,
            description: description.trim().to_string(),
            created: parse_wmi_datetime(creation_time),
            creation_time: creation_time.trim().to_string(),
        })
    }

    /// When it was created, in `zone`; as Windows wrote it when that was no
    /// WMI date.
    pub fn time_in<Tz: TimeZone>(&self, zone: &Tz) -> String
    where
        Tz::Offset: Display,
    {
        match self.created {
            Some(created) => created.with_timezone(zone).format(TIME_FORMAT).to_string(),
            None => self.creation_time.clone(),
        }
    }

    /// `255 | WinMedic Auto-Restore Point (before repairs) | 09 Oct 2026, 22:10`.
    pub fn line_in<Tz: TimeZone>(&self, zone: &Tz) -> String
    where
        Tz::Offset: Display,
    {
        format!(
            "{} | {} | {}",
            self.sequence,
            self.description,
            self.time_in(zone)
        )
    }
}

/// The restore points in [`LIST_SCRIPT`]'s output; lines that are none are
/// left out.
pub fn parse_restore_points(stdout: &str) -> Vec<RestorePoint> {
    stdout.lines().filter_map(RestorePoint::parse).collect()
}

/// What Settings lists for [`LIST_SCRIPT`]'s output: each point with its time
/// in local time. A line that does not parse is shown as it came, rather than
/// not at all.
pub fn settings_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            RestorePoint::parse(line).map_or_else(|| line.to_string(), |p| p.line_in(&Local))
        })
        .collect()
}

/// Query existing Windows restore points, as Settings lists them.
pub async fn list_restore_points() -> Vec<String> {
    match run_powershell(LIST_SCRIPT, Duration::from_secs(30)).await {
        Ok(out) => settings_lines(&out.stdout),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RestorePointOutcome as O;

    const CAPTURED_POINTS: &str =
        include_str!("../../tests/fixtures/console/powershell_restore_points.txt");

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn daily_limit(name: &str) -> DailyLimit {
        let dir = std::env::temp_dir().join(format!("winmedic_rp_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = RegKey::load_app_key(dir.join("limit.dat"), false).unwrap();
        DailyLimit {
            limit: root.create_subkey("SystemRestore").unwrap().0,
            note: root.create_subkey("WinMedic").unwrap().0,
        }
    }

    fn state(l: &DailyLimit) -> (Option<u32>, Option<String>) {
        (
            l.limit.get_value(CREATION_FREQUENCY).ok(),
            l.note.get_value(FREQUENCY_BEFORE).ok(),
        )
    }

    #[test]
    fn parse_checkpoint_output_table() {
        for (input, want, prot) in [
            ("noise\nWINMEDIC_RP:CREATED\n", O::Created, true),
            ("WINMEDIC_RP:THROTTLED", O::Throttled, false),
            ("WINMEDIC_RP:UNVERIFIED", O::Unverified, false),
            (
                "WINMEDIC_RP:ERROR:Access is denied",
                O::Failed("Access is denied".into()),
                false,
            ),
            (
                "WINMEDIC_RP:UNVERIFIED\nWINMEDIC_RP:CREATED",
                O::Created,
                true,
            ),
            ("WINMEDIC_RP:SEQ:11:12", O::Created, true),
            ("WINMEDIC_RP:SEQ:NONE:1", O::Created, true),
            ("WINMEDIC_RP:SEQ:12:12", O::Throttled, false),
            ("WINMEDIC_RP:SEQ:UNREADABLE:12", O::Unverified, false),
            ("WINMEDIC_RP:SEQ:12:UNREADABLE", O::Unverified, false),
            (
                "WINMEDIC_RP:SEQ:UNREADABLE:UNREADABLE",
                O::Unverified,
                false,
            ),
            ("WINMEDIC_RP:SEQ:12:NONE", O::Unverified, false),
        ] {
            let out = parse_checkpoint_output(input);
            assert!(
                out == want && out.is_protected() == prot,
                "{input}: {out:?}"
            );
        }
        for bad in [
            "Erfolg",
            "   \n  ",
            "WINMEDIC_RP:SEQ:NONE:NONE",
            "WINMEDIC_RP:SEQ:12",
            "WINMEDIC_RP:SEQ:x:y",
        ] {
            let out = parse_checkpoint_output(bad);
            assert!(
                matches!(out, O::Failed(_)) && !out.is_protected(),
                "{bad}: {out:?}"
            );
        }
    }

    #[tokio::test]
    async fn checkpoint_script_escaping_guards_and_syntax() {
        let inj = checkpoint_script("WinMedic O'Brien $(whoami) `hostname`");
        assert!(
            inj.contains("'WinMedic O''Brien $(whoami) `hostname`'") && !inj.contains("O'Brien")
        );
        let plain = checkpoint_script("WinMedic Auto-Restore Point (before repairs)");
        assert!(plain.contains("'WinMedic Auto-Restore Point (before repairs)'"));
        assert!(plain.contains(r#"Enable-ComputerRestore -Drive "$env:SystemDrive\""#));
        assert!(
            plain.contains("Get-ComputerRestorePoint -ErrorAction Stop")
                && plain.contains("return 'UNREADABLE'")
        );
        assert!(
            !plain.contains("SystemRestorePointCreationFrequency") && !plain.contains("'C:\\'")
        );
        let call = plain
            .lines()
            .find(|l| l.contains("Checkpoint-Computer"))
            .unwrap();
        assert!(
            call.contains("-ErrorAction Stop") && call.contains("-WarningAction SilentlyContinue")
        );
        let ps = checkpoint_script("WinMedic O'Brien \u{2019}s point");
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&ps).await,
            0,
            "{ps}"
        );
    }

    #[test]
    fn daily_limit_lift_drop_and_crash_recovery() {
        let lifted = daily_limit("unset").lift().unwrap();
        assert_eq!(state(&lifted.limit), (Some(0), Some(NOT_SET.into())));
        drop(lifted);
        assert_eq!(state(&daily_limit("unset")), (None, None));

        let set = daily_limit("set");
        set.limit.set_value(CREATION_FREQUENCY, &720u32).unwrap();
        let lifted = set.lift().unwrap();
        assert_eq!(state(&lifted.limit).0, Some(0));
        drop(lifted);
        assert_eq!(state(&daily_limit("set")), (Some(720), None));

        let killed = daily_limit("killed");
        killed
            .limit
            .set_value(CREATION_FREQUENCY, &1440u32)
            .unwrap();
        std::mem::forget(killed.lift().unwrap());
        let left = daily_limit("killed");
        assert_eq!(state(&left).0, Some(0));
        let lifted = left.lift().unwrap();
        assert_eq!(state(&lifted.limit).1.as_deref(), Some("1440"));
        std::mem::forget(lifted);

        let next = daily_limit("killed");
        next.put_back().unwrap();
        assert_eq!(state(&next), (Some(1440), None));
        next.put_back().unwrap();
        assert_eq!(state(&next).0, Some(1440));
    }

    #[tokio::test]
    async fn service_seams_audit_details_and_no_live_test_guard() {
        let def = RestorePointService::default();
        assert!(!def.is_live() && RestorePointService::real().is_live());
        let res = def.create("Before repairs").await;
        assert!(
            !res.success && res.outcome == O::NotRequested && res.description == "Before repairs"
        );
        assert!(
            crate::utils::test_guard::integration_test_lines_mentioning(
                "RestorePointService::real"
            )
            .is_empty()
        );

        for (outcome, ms, suffix) in [
            (O::Created, 12_000, Some(" (12 s)")),
            (O::Created, 300, Some(" (0 s)")),
            (O::Created, 12_499, Some(" (12 s)")),
            (O::Created, 12_500, Some(" (13 s)")),
            (O::Throttled, 47_000, Some(" (47 s)")),
            (O::Unverified, 47_000, Some(" (47 s)")),
            (O::Failed("denied".into()), 180_000, Some(" (180 s)")),
            (O::NotRequested, 12_000, None),
        ] {
            let d = RestorePointResult::from_outcome("Before repairs", outcome.clone())
                .audit_details(Duration::from_millis(ms));
            assert_eq!(
                d,
                suffix.map_or_else(
                    || outcome.message(),
                    |s| format!("{}{s}", outcome.message())
                )
            );
        }
    }

    #[test]
    fn wmi_datetime_and_restore_point_parsing() {
        let pts = parse_restore_points(CAPTURED_POINTS);
        assert_eq!(
            pts.iter().map(|p| p.sequence).collect::<Vec<_>>(),
            [249, 250, 251, 252, 253, 254, 255]
        );
        assert_eq!(pts[0].created, Some(utc("2026-10-08T17:15:52.483597Z")));
        assert_eq!(pts[6].created, Some(utc("2026-10-09T20:10:51.313055Z")));
        let berlin = FixedOffset::east_opt(2 * 3600).unwrap();
        assert_eq!(
            pts[6].line_in(&berlin),
            "255 | WinMedic Auto-Restore Point (before repairs) | 09 Oct 2026, 22:10"
        );
        assert_eq!(pts[6].time_in(&Utc), "09 Oct 2026, 20:10");
        let lines = settings_lines(CAPTURED_POINTS);
        assert!(
            lines.len() == 7
                && lines
                    .iter()
                    .zip(&pts)
                    .all(|(l, p)| *l == p.line_in(&Local) && !l.contains("-000"))
        );

        for (t, want) in [
            ("20261009221311.500000+120", Some("2026-10-09T20:13:11.5Z")),
            ("20261009221311.500000-300", Some("2026-10-10T03:13:11.5Z")),
            ("20261009221311.500000+330", Some("2026-10-09T16:43:11.5Z")),
            ("", None),
            ("09.10.2026 22:13:11", None),
            ("20261009221311.500000", None),
            ("20261309221311.500000-000", None),
            ("20261009221311.500000*000", None),
            ("2026100922131*.******+***", None),
            ("20261009221311,500000-000", None),
            ("20261009221311.5000ä-000", None),
        ] {
            assert_eq!(parse_wmi_datetime(t), want.map(utc), "{t}");
        }
        let bar = RestorePoint::parse("256 | Before A | B | 20261009201051.313055-000").unwrap();
        assert_eq!(
            (bar.sequence, bar.description.as_str()),
            (256, "Before A | B")
        );
        let raw = RestorePoint::parse("256 | Manual point | not a date").unwrap();
        assert!(raw.created.is_none() && raw.line_in(&Utc) == "256 | Manual point | not a date");
        assert_eq!(
            settings_lines("256 | Manual | x\r\n\r\nother\r\n"),
            ["256 | Manual | x", "other"]
        );
        assert!(parse_restore_points("bad\nx | y | 20261009201051.313055-000").is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn limit_lock_race_junctions_and_pinning() {
        use std::os::windows::process::CommandExt;
        let base = crate::utils::test_tmp::TempDir::new("rp_lock");
        let lock_dir = base.create_dir("lock");
        let hive = format!("race_{}", std::process::id());
        let limit = daily_limit(&hive);
        limit.limit.set_value(CREATION_FREQUENCY, &1440u32).unwrap();
        let lifted = limit
            .lift_with_lock(LimitLock::try_acquire_in(&lock_dir, false).unwrap())
            .unwrap();
        assert_eq!(state(&lifted.limit), (Some(0), Some("1440".into())));
        put_back_if_unlocked(&lock_dir, false, || Some(daily_limit(&hive)));
        assert_eq!(state(&daily_limit(&hive)), (Some(0), Some("1440".into())));
        drop(lifted);
        let after = daily_limit(&hive);
        assert_eq!(state(&after), (Some(1440), None));
        after.limit.set_value(CREATION_FREQUENCY, &0u32).unwrap();
        after.note.set_value(FREQUENCY_BEFORE, &"1440").unwrap();
        std::fs::write(lock_dir.join(LIMIT_LOCK_FILE_NAME), b"").unwrap();
        put_back_if_unlocked(&lock_dir, false, || Some(daily_limit(&hive)));
        assert_eq!(state(&daily_limit(&hive)), (Some(1440), None));

        let mklink = |l: &std::path::Path, t: &std::path::Path| {
            assert!(
                std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                    .args(["/d", "/c", "mklink", "/J"])
                    .arg(l)
                    .arg(t)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        };
        let victim = base.create_dir("victim");
        let jdir = base.join("jdir");
        mklink(&jdir, &victim);
        assert!(
            LimitLock::try_acquire_in(&jdir, false).is_none()
                && LimitLock::try_acquire_in(&jdir.join("sub"), false).is_none()
        );
        assert!(!victim.join(LIMIT_LOCK_FILE_NAME).exists() && !victim.join("sub").exists());
        let pdir = base.create_dir("planted");
        let plock = pdir.join(LIMIT_LOCK_FILE_NAME);
        mklink(&plock, &victim);
        assert!(
            LimitLock::try_acquire_in(&pdir, false).is_none()
                && crate::utils::acl::is_reparse_path(&plock)
        );
        let udir = base.create_dir("user_owned");
        assert!(
            LimitLock::try_acquire_in(&udir, true).is_none()
                && !udir.join(LIMIT_LOCK_FILE_NAME).exists()
        );
        let held = LimitLock::try_acquire_in(&udir, false).unwrap();
        assert!(
            LimitLock::try_acquire_in(&udir, false).is_none()
                && std::fs::rename(&udir, base.join("moved")).is_err()
        );
        drop(held);
        let _ = std::fs::remove_dir(&plock);
        let _ = std::fs::remove_dir(&jdir);
    }
}
