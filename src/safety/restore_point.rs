use crate::safety::reg_backup::MACHINE_KEY;
use crate::utils::cmd::{ps_single_quoted, run_powershell};
use chrono::{DateTime, FixedOffset, Local, NaiveDate, TimeZone, Utc};
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

/// Marker prefix the checkpoint script prints so the Rust side never has to
/// match on Windows' localized status text.
const RESULT_MARKER: &str = "WINMEDIC_RP:";

/// What actually happened when a restore point was requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestorePointOutcome {
    /// A new restore point exists that did not exist before.
    Created,
    /// No new restore point appeared although older ones exist. By default
    /// Windows allows only one per 24 hours (`SystemRestorePointCreationFrequency`,
    /// 1440 minutes); the script lifts that for its own checkpoint, so this is
    /// Windows declining for another reason.
    Throttled,
    /// The checkpoint call did not fail, but the restore point list could not be
    /// read back, so creation could not be confirmed. Usually missing rights.
    Unverified,
    /// The checkpoint call itself failed.
    Failed(String),
    /// Windows was never asked. Only an engine built without the real
    /// [`RestorePointService`] reports this — see [`RestorePointService::inert`].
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

    /// The details of the audit entry: the message and how long Windows took,
    /// in whole seconds, rounded: `A VSS restore point was created. (12 s)`.
    ///
    /// The audit log has no line for when the restore point began, so the
    /// time it took was in no log that is kept (#319). Every answer Windows
    /// gave carries it, a point that failed as much as one that was created.
    /// [`RestorePointOutcome::NotRequested`] carries none: Windows was never
    /// asked, so nothing took any time.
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

/// Whether a restore point was added between the two readings.
///
/// A list that could not be read says nothing, before or after. The script
/// used to return -1 for it as for an empty list: a first read that failed
/// and a second one that showed older points made any of them count as new,
/// and the repairs ran as protected without a restore point (#267).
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

/// Windows' once-a-day limit for restore points, and where WinMedic notes
/// what it was.
///
/// Windows creates at most one restore point a day and skips the rest
/// silently. A frequency of 0 lifts that, as Microsoft documents for
/// CreateRestorePoint. The script used to set it and put it back in a
/// `finally`: when `Checkpoint-Computer` ran into the time limit, which a
/// broken VSS makes likely, or WinMedic ended meanwhile, PowerShell was ended
/// inside the `try`, the value stayed 0, and every later run took 0 for the
/// old value (#267). Now the old value is noted before it is changed, put
/// back when the [`LiftedLimit`] is dropped, whatever ended the checkpoint,
/// and put back by the next start when WinMedic itself was ended.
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
    #[cfg(windows)]
    _dir: std::fs::File,
    _file: std::fs::File,
}

impl LimitLock {
    /// Non-blocking attempt to acquire the restore-point limit lock in `dir`.
    /// Returns `None` if another WinMedic process currently holds the lock, or
    /// if `dir` is a link/junction or fails the admin-only ACL check when
    /// `require_admin_acl` is true.
    fn try_acquire_in(dir: &std::path::Path, require_admin_acl: bool) -> Option<Self> {
        #[cfg(windows)]
        {
            use crate::utils::acl::{self, Part};
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
                FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
                FILE_SHARE_WRITE,
            };

            if require_admin_acl {
                acl::create_admin_only_dir(dir).ok()?;
            } else {
                for ancestor in dir
                    .ancestors()
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                {
                    match ancestor.symlink_metadata() {
                        Ok(meta) => {
                            if meta.file_type().is_symlink()
                                || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                                || !meta.is_dir()
                            {
                                return None;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if let Err(err) = std::fs::create_dir(ancestor)
                                && err.kind() != std::io::ErrorKind::AlreadyExists
                            {
                                return None;
                            }
                        }
                        Err(_) => return None,
                    }
                }
            }

            let dir_handle = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(dir)
                .ok()?;
            let dir_meta = dir_handle.metadata().ok()?;
            if dir_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !dir_meta.is_dir()
            {
                return None;
            }
            let canonical_dir = acl::final_path_of_file(&dir_handle).ok()?;
            if !acl::same_final_path(dir, &canonical_dir) {
                return None;
            }
            if require_admin_acl
                && acl::who_else_can_change_file(&dir_handle, Part::Store)
                    .ok()?
                    .is_some()
            {
                return None;
            }

            let lock_path = canonical_dir.join(LIMIT_LOCK_FILE_NAME);
            if lock_path.symlink_metadata().is_ok_and(|meta| {
                meta.file_type().is_symlink()
                    || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            }) {
                return None;
            }

            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE)
                .open(&lock_path)
                .ok()?;
            let file_meta = file.metadata().ok()?;
            if file_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || file_meta.is_dir()
            {
                return None;
            }
            let actual = acl::final_path_of_file(&file).ok()?;
            if !acl::same_final_path(&lock_path, &actual) {
                return None;
            }
            Some(Self {
                _dir: dir_handle,
                _file: file,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = require_admin_acl;
            std::fs::create_dir_all(dir).ok()?;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .open(dir.join(LIMIT_LOCK_FILE_NAME))
                .ok()?;
            Some(Self { _file: file })
        }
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
/// see [`DailyLimit`].
///
/// Skips restoring the limit if another WinMedic instance currently holds the
/// cross-process restore-point lock (e.g. a GUI repair running concurrently
/// with `WinMedicHelper` or `winmedic --scan`).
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
/// `SystemActions` seams: [`Default`] is the *inert* implementation, and the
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

    #[test]
    fn parses_created() {
        let out = parse_checkpoint_output("noise\nWINMEDIC_RP:CREATED\n");
        assert_eq!(out, RestorePointOutcome::Created);
        assert!(out.is_protected());
    }

    #[test]
    fn parses_throttled_as_unprotected() {
        let out = parse_checkpoint_output("WINMEDIC_RP:THROTTLED");
        assert_eq!(out, RestorePointOutcome::Throttled);
        // The whole point of this change: a throttled run is not protected.
        assert!(!out.is_protected());
        assert!(out.message().contains("once-a-day limit"));
    }

    #[test]
    fn parses_unverified() {
        let out = parse_checkpoint_output("WINMEDIC_RP:UNVERIFIED");
        assert_eq!(out, RestorePointOutcome::Unverified);
        assert!(!out.is_protected());
    }

    #[test]
    fn parses_error_with_detail() {
        let out = parse_checkpoint_output("WINMEDIC_RP:ERROR:Access is denied");
        assert_eq!(
            out,
            RestorePointOutcome::Failed("Access is denied".to_string())
        );
        assert!(out.message().contains("Access is denied"));
    }

    #[test]
    fn missing_marker_is_a_failure_not_a_success() {
        // A localized success banner without our marker must never read as success.
        let out = parse_checkpoint_output("Der Vorgang wurde erfolgreich beendet.");
        assert!(matches!(out, RestorePointOutcome::Failed(_)));
        assert!(!out.is_protected());
    }

    #[test]
    fn empty_output_is_a_failure() {
        assert!(matches!(
            parse_checkpoint_output("   \n  "),
            RestorePointOutcome::Failed(_)
        ));
    }

    #[test]
    fn last_marker_wins() {
        // Enable-ComputerRestore chatter before the real verdict must not shadow it.
        let out = parse_checkpoint_output("WINMEDIC_RP:UNVERIFIED\nWINMEDIC_RP:CREATED");
        assert_eq!(out, RestorePointOutcome::Created);
    }

    #[test]
    fn description_is_escaped_into_the_script() {
        let script = checkpoint_script("WinMedic O'Brien $(whoami) `hostname`");
        // Single quotes are doubled, so the injected text stays one literal string.
        assert!(script.contains("'WinMedic O''Brien $(whoami) `hostname`'"));
        // And the string never terminates early, which is what would let the
        // rest execute as code.
        assert!(!script.contains("O'Brien"));
    }

    /// Windows' limit and WinMedic's note in a private hive in a temp file,
    /// so that no key of this PC is written. A second call opens the same
    /// hive, as the next start of WinMedic opens the same registry.
    fn daily_limit(name: &str) -> DailyLimit {
        let dir = std::env::temp_dir().join(format!(
            "winmedic_restore_point_{name}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let root = RegKey::load_app_key(dir.join("limit.dat"), false).unwrap();
        DailyLimit {
            limit: root.create_subkey("SystemRestore").unwrap().0,
            note: root.create_subkey("WinMedic").unwrap().0,
        }
    }

    fn frequency(limit: &DailyLimit) -> Option<u32> {
        limit.limit.get_value(CREATION_FREQUENCY).ok()
    }

    fn note(limit: &DailyLimit) -> Option<String> {
        limit.note.get_value(FREQUENCY_BEFORE).ok()
    }

    /// The once-a-day limit is lifted for WinMedic's own checkpoint only, and
    /// whatever was set before comes back when the checkpoint ends, however
    /// it ends: dropping the guard is what a timeout and a cancel do too.
    #[test]
    fn the_daily_limit_is_lifted_for_the_checkpoint_and_put_back() {
        // Not set, as on an untouched Windows.
        let lifted = daily_limit("unset").lift().unwrap();
        assert_eq!(frequency(&lifted.limit), Some(0));
        assert_eq!(note(&lifted.limit).as_deref(), Some(NOT_SET));
        drop(lifted);
        let after = daily_limit("unset");
        assert_eq!(frequency(&after), None, "the value is gone again");
        assert_eq!(note(&after), None);

        // Set by the user or a policy.
        let limit = daily_limit("set");
        limit.limit.set_value(CREATION_FREQUENCY, &720u32).unwrap();
        let lifted = limit.lift().unwrap();
        assert_eq!(frequency(&lifted.limit), Some(0));
        drop(lifted);
        let after = daily_limit("set");
        assert_eq!(frequency(&after), Some(720));
        assert_eq!(note(&after), None);

        // The script itself no longer touches the value.
        let script = checkpoint_script("x");
        assert!(!script.contains("SystemRestorePointCreationFrequency"));
    }

    /// #267. WinMedic ended while the limit was lifted: nothing put it back.
    /// The next start does, and a checkpoint before that keeps the note.
    #[test]
    fn a_limit_left_lifted_is_put_back_by_the_next_start() {
        let limit = daily_limit("killed");
        limit.limit.set_value(CREATION_FREQUENCY, &1440u32).unwrap();
        std::mem::forget(limit.lift().unwrap());
        let left = daily_limit("killed");
        assert_eq!(frequency(&left), Some(0));

        // Another checkpoint first: 0 is not taken for the old value.
        let lifted = left.lift().unwrap();
        assert_eq!(note(&lifted.limit).as_deref(), Some("1440"));
        std::mem::forget(lifted);

        let next_start = daily_limit("killed");
        next_start.put_back().unwrap();
        assert_eq!(frequency(&next_start), Some(1440));
        assert_eq!(note(&next_start), None);

        // Without a note the next start changes nothing.
        next_start.put_back().unwrap();
        assert_eq!(frequency(&next_start), Some(1440));
    }

    /// #267. Only two readings that both worked can show a new point.
    #[test]
    fn a_list_that_could_not_be_read_confirms_nothing() {
        let outcome = |line: &str| parse_checkpoint_output(&format!("WINMEDIC_RP:SEQ:{line}"));

        assert_eq!(outcome("11:12"), RestorePointOutcome::Created);
        assert_eq!(outcome("NONE:1"), RestorePointOutcome::Created);
        assert_eq!(outcome("12:12"), RestorePointOutcome::Throttled);
        // The first read failed, the second shows the points from before.
        assert_eq!(outcome("UNREADABLE:12"), RestorePointOutcome::Unverified);
        assert_eq!(outcome("12:UNREADABLE"), RestorePointOutcome::Unverified);
        assert_eq!(
            outcome("UNREADABLE:UNREADABLE"),
            RestorePointOutcome::Unverified
        );
        assert_eq!(outcome("12:NONE"), RestorePointOutcome::Unverified);
        assert!(matches!(
            outcome("NONE:NONE"),
            RestorePointOutcome::Failed(_)
        ));
        assert!(matches!(outcome("12"), RestorePointOutcome::Failed(_)));
        assert!(matches!(outcome("x:y"), RestorePointOutcome::Failed(_)));

        let script = checkpoint_script("x");
        assert!(script.contains("Get-ComputerRestorePoint -ErrorAction Stop"));
        assert!(script.contains("return 'UNREADABLE'"));
    }

    /// System Protection is switched on for the drive Windows is on, which is
    /// not always C:.
    #[test]
    fn protection_is_switched_on_for_the_system_drive() {
        let script = checkpoint_script("x");
        assert!(script.contains(r#"Enable-ComputerRestore -Drive "$env:SystemDrive\""#));
        assert!(!script.contains("'C:\\'"));
    }

    #[tokio::test]
    async fn the_checkpoint_script_parses() {
        let script = checkpoint_script("WinMedic O'Brien \u{2019}s point");
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&script).await,
            0,
            "{script}"
        );
    }

    #[test]
    fn plain_description_survives_unchanged() {
        let script = checkpoint_script("WinMedic Auto-Restore Point (before repairs)");
        assert!(script.contains("'WinMedic Auto-Restore Point (before repairs)'"));
    }

    /// The default service must not reach Windows, and must say so honestly
    /// rather than reporting a protection that does not exist.
    #[tokio::test]
    async fn the_default_service_creates_nothing() {
        let service = RestorePointService::default();
        assert!(!service.is_live());

        let res = service
            .create("WinMedic Auto-Restore Point (before repairs)")
            .await;
        assert!(!res.success);
        assert_eq!(res.outcome, RestorePointOutcome::NotRequested);
        assert_eq!(
            res.description,
            "WinMedic Auto-Restore Point (before repairs)"
        );
    }

    #[test]
    fn the_real_service_is_marked_live() {
        // Marked, not called: calling it would create a restore point on
        // whichever machine runs the suite.
        assert!(RestorePointService::real().is_live());
    }

    /// No test may build a live [`RestorePointService`]. `Checkpoint-Computer`
    /// takes up to a minute, needs elevation, and — when it does succeed —
    /// leaves a real restore point on the machine that ran `cargo test`.
    #[test]
    fn no_test_in_the_tree_creates_a_restore_point() {
        let offenders = crate::utils::test_guard::integration_test_lines_mentioning(
            "RestorePointService::real",
        );

        assert!(
            offenders.is_empty(),
            "these tests would run Checkpoint-Computer on the test machine; leave the engine's \
             inert default in place and assert on the VssStarted/VssCompleted events instead: {:?}",
            offenders
        );
    }

    #[test]
    fn result_carries_outcome_and_description() {
        let res =
            RestorePointResult::from_outcome("Before repairs", RestorePointOutcome::Throttled);
        assert!(!res.success);
        assert_eq!(res.outcome, RestorePointOutcome::Throttled);
        assert_eq!(res.description, "Before repairs");
        assert!(!res.message.is_empty());
    }

    /// #319. The audit entry says how long the restore point took, whatever
    /// Windows answered, in whole seconds.
    #[test]
    fn the_audit_details_say_how_long_the_restore_point_took() {
        let details = |outcome: RestorePointOutcome, millis: u64| {
            RestorePointResult::from_outcome("Before repairs", outcome)
                .audit_details(Duration::from_millis(millis))
        };

        assert_eq!(
            details(RestorePointOutcome::Created, 12_000),
            "A VSS restore point was created. (12 s)"
        );
        assert_eq!(
            details(
                RestorePointOutcome::Failed("Access is denied".into()),
                180_000
            ),
            "Restore point failed: Access is denied (180 s)"
        );
        for outcome in [
            RestorePointOutcome::Throttled,
            RestorePointOutcome::Unverified,
        ] {
            let message = outcome.message();
            assert_eq!(details(outcome, 47_000), format!("{message} (47 s)"));
        }

        // Rounded, not cut off.
        assert!(details(RestorePointOutcome::Created, 300).ends_with(" (0 s)"));
        assert!(details(RestorePointOutcome::Created, 12_499).ends_with(" (12 s)"));
        assert!(details(RestorePointOutcome::Created, 12_500).ends_with(" (13 s)"));

        // Windows was never asked: there is no time to tell.
        assert_eq!(
            details(RestorePointOutcome::NotRequested, 12_000),
            RestorePointOutcome::NotRequested.message()
        );
    }

    /// What [`LIST_SCRIPT`] printed, elevated, on the development PC; see
    /// tests/fixtures/README.md.
    const CAPTURED_POINTS: &str =
        include_str!("../../tests/fixtures/console/powershell_restore_points.txt");

    fn utc(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn the_captured_points_parse_with_their_times_in_utc() {
        let points = parse_restore_points(CAPTURED_POINTS);
        let sequences: Vec<u32> = points.iter().map(|p| p.sequence).collect();
        assert_eq!(sequences, [249, 250, 251, 252, 253, 254, 255]);
        assert_eq!(points[1].description, "Windows Modules Installer");
        assert_eq!(
            points[6].description,
            "WinMedic Auto-Restore Point (before repairs)"
        );
        // `-000`: the times are UTC.
        assert_eq!(points[6].created, Some(utc("2026-10-09T20:10:51.313055Z")));
        assert_eq!(points[0].created, Some(utc("2026-10-08T17:15:52.483597Z")));
    }

    /// 20261009201051 UTC was 22:10:51 on the PC the list was captured on,
    /// two hours ahead of UTC in October.
    #[test]
    fn settings_shows_the_time_where_the_pc_is() {
        let point = RestorePoint::parse(CAPTURED_POINTS.lines().last().unwrap()).unwrap();
        let berlin = FixedOffset::east_opt(2 * 3600).unwrap();
        assert_eq!(
            point.line_in(&berlin),
            "255 | WinMedic Auto-Restore Point (before repairs) | 09 Oct 2026, 22:10"
        );
        assert_eq!(point.time_in(&Utc), "09 Oct 2026, 20:10");
    }

    /// Settings lists every captured point, and none as a WMI date string.
    #[test]
    fn settings_lists_no_wmi_date() {
        let lines = settings_lines(CAPTURED_POINTS);
        assert_eq!(lines.len(), 7, "{lines:?}");
        for (line, point) in lines.iter().zip(parse_restore_points(CAPTURED_POINTS)) {
            assert_eq!(*line, point.line_in(&Local));
            assert!(
                !line.contains("-000") && !line.contains(".483597"),
                "{line}"
            );
        }
    }

    /// The offset is minutes ahead of UTC, with a sign: the issue's example
    /// was taken two hours ahead of UTC.
    #[test]
    fn the_offset_is_signed_minutes() {
        assert_eq!(
            parse_wmi_datetime("20261009221311.500000+120"),
            Some(utc("2026-10-09T20:13:11.5Z"))
        );
        assert_eq!(
            parse_wmi_datetime("20261009221311.500000-300"),
            Some(utc("2026-10-10T03:13:11.5Z"))
        );
        assert_eq!(
            parse_wmi_datetime("20261009221311.500000+330"),
            Some(utc("2026-10-09T16:43:11.5Z"))
        );
    }

    #[test]
    fn what_is_no_wmi_date_is_none() {
        for text in [
            "",
            "09.10.2026 22:13:11",
            "20261009221311.500000",
            "20261309221311.500000-000",
            "20261009221311.500000*000",
            "2026100922131*.******+***",
            "20261009221311,500000-000",
            "20261009221311.5000ä-000",
        ] {
            assert_eq!(parse_wmi_datetime(text), None, "{text}");
        }
    }

    /// A description of its own may contain ` | `.
    #[test]
    fn a_bar_in_the_description_stays_in_it() {
        let point = RestorePoint::parse("256 | Before A | B | 20261009201051.313055-000").unwrap();
        assert_eq!(point.sequence, 256);
        assert_eq!(point.description, "Before A | B");
        assert_eq!(point.created, Some(utc("2026-10-09T20:10:51.313055Z")));
    }

    /// A time that is no WMI date is shown as Windows wrote it, and a line
    /// that is no point at all as it came: neither vanishes.
    #[test]
    fn what_does_not_parse_is_shown_raw() {
        let point = RestorePoint::parse("256 | Manual point | not a date").unwrap();
        assert_eq!(point.created, None);
        assert_eq!(point.line_in(&Utc), "256 | Manual point | not a date");

        let lines = settings_lines("256 | Manual point | not a date\r\n\r\nsomething else\r\n");
        assert_eq!(lines, ["256 | Manual point | not a date", "something else"]);
        assert!(
            parse_restore_points("something else\nx | y | 20261009201051.313055-000").is_empty()
        );
    }

    #[test]
    fn checkpoint_script_stops_on_non_terminating_errors_while_silencing_warnings() {
        let script = checkpoint_script("Before repairs");
        let call_line = script
            .lines()
            .find(|line| line.contains("Checkpoint-Computer"))
            .expect("script must invoke Checkpoint-Computer");
        assert!(
            call_line.contains("-ErrorAction Stop"),
            "Checkpoint-Computer must use -ErrorAction Stop so VSS/GPO errors enter catch: {call_line}"
        );
        assert!(
            call_line.contains("-WarningAction SilentlyContinue"),
            "Checkpoint-Computer must still silence 24h throttle warnings: {call_line}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn put_back_if_unlocked_does_not_sabotage_in_flight_restore_point_and_recovers_stale() {
        let lock_dir = std::env::temp_dir().join(format!(
            "winmedic_rp_lock_race_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&lock_dir).unwrap();

        let hive_name = format!("race_{}", std::process::id());
        let limit = daily_limit(&hive_name);
        limit.limit.set_value(CREATION_FREQUENCY, &1440u32).unwrap();

        // Instance A acquires the cross-process lock and lifts the limit to 0.
        let lock = LimitLock::try_acquire_in(&lock_dir, false).expect("initial lock acquisition");
        let lifted = limit.lift_with_lock(lock).unwrap();
        assert_eq!(frequency(&lifted.limit), Some(0));
        assert_eq!(note(&lifted.limit).as_deref(), Some("1440"));

        // Instance B (`WinMedicHelper` or `winmedic --scan`) starts mid-flight
        // and calls `put_back_if_unlocked`: it MUST leave frequency at 0 and
        // preserve the note while Instance A holds the lock.
        put_back_if_unlocked(&lock_dir, false, || Some(daily_limit(&hive_name)));
        let during = daily_limit(&hive_name);
        assert_eq!(
            frequency(&during),
            Some(0),
            "startup put_back must not restore throttle while a checkpoint is in flight"
        );
        assert_eq!(note(&during).as_deref(), Some("1440"));

        // Dropping Instance A's guard restores the limit and releases the lock.
        drop(lifted);
        let after_drop = daily_limit(&hive_name);
        assert_eq!(frequency(&after_drop), Some(1440));
        assert_eq!(note(&after_drop), None);

        // Simulate a crashed process that left the limit lifted (0) and note
        // behind, with nobody holding the lock file anymore (even if a stale
        // 0-byte lock file survived a power cut).
        after_drop
            .limit
            .set_value(CREATION_FREQUENCY, &0u32)
            .unwrap();
        after_drop
            .note
            .set_value(FREQUENCY_BEFORE, &"1440")
            .unwrap();
        std::fs::write(lock_dir.join(LIMIT_LOCK_FILE_NAME), b"").unwrap();

        // Next startup acquires the lock and cleans up the stale state.
        put_back_if_unlocked(&lock_dir, false, || Some(daily_limit(&hive_name)));
        let recovered = daily_limit(&hive_name);
        assert_eq!(frequency(&recovered), Some(1440));
        assert_eq!(note(&recovered), None);

        let _ = std::fs::remove_dir_all(&lock_dir);
    }
}
