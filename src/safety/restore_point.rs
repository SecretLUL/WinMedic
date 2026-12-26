use crate::safety::reg_backup::MACHINE_KEY;
use crate::utils::cmd::{ps_single_quoted, run_powershell};
use chrono::{DateTime, FixedOffset, Local, NaiveDate, TimeZone, Utc};
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

const RESULT_MARKER: &str = "WINMEDIC_RP:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestorePointOutcome {
    Created,
    Throttled,
    Unverified,
    Failed(String),
    NotRequested,
}

impl RestorePointOutcome {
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
            Self::Failed(err) => format!("Restore point failed: {}", err),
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

    pub fn audit_details(&self, took: Duration) -> String {
        if self.outcome == RestorePointOutcome::NotRequested {
            return self.message.clone();
        }
        format!("{} ({:.0} s)", self.message, took.as_secs_f64().round())
    }
}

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
            RestorePointOutcome::Failed(if detail.is_empty() {
                "unknown error".to_string()
            } else {
                detail.to_string()
            })
        }
        None => {
            let tail = output.trim();
            RestorePointOutcome::Failed(if tail.is_empty() {
                "PowerShell produced no output".to_string()
            } else {
                tail.lines().next_back().unwrap_or(tail).trim().to_string()
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewestPoint {
    Number(u32),
    None,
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
            Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
            # 24h rate limit is reported as a warning; -ErrorAction Stop turns real failures into exceptions.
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

const SYSTEM_RESTORE_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";
const CREATION_FREQUENCY: &str = "SystemRestorePointCreationFrequency";
const FREQUENCY_BEFORE: &str = "RestorePointFrequencyBefore";
const NOT_SET: &str = "not set";
const LIMIT_LOCK_FILE_NAME: &str = ".restore_point_limit.lock";

/// Persists the prior 24h throttle value so drop or next startup restores it even after a crash.
struct DailyLimit {
    limit: RegKey,
    note: RegKey,
}

impl DailyLimit {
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

    fn record_and_zero(&self) -> std::io::Result<()> {
        if self.note.get_value::<String, _>(FREQUENCY_BEFORE).is_err() {
            let before = match self.limit.get_value::<u32, _>(CREATION_FREQUENCY) {
                Ok(minutes) => minutes.to_string(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => NOT_SET.to_string(),
                Err(e) => return Err(e),
            };
            self.note.set_value(FREQUENCY_BEFORE, &before)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn lift(self) -> std::io::Result<LiftedLimit> {
        self.record_and_zero()?;
        let lifted = LiftedLimit {
            limit: self,
            _lock: None,
        };
        lifted.limit.limit.set_value(CREATION_FREQUENCY, &0u32)?;
        Ok(lifted)
    }

    fn lift_with_lock(self, lock: LimitLock) -> std::io::Result<LiftedLimit> {
        self.record_and_zero()?;
        let lifted = LiftedLimit {
            limit: self,
            _lock: Some(lock),
        };
        lifted.limit.limit.set_value(CREATION_FREQUENCY, &0u32)?;
        Ok(lifted)
    }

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

    fn has_note(&self) -> bool {
        self.note.get_value::<String, _>(FREQUENCY_BEFORE).is_ok()
    }
}

// File lock has no thread affinity across `.await` and is released by the OS on crash.
struct LimitLock {
    _dir: crate::utils::acl::PinnedDir,
    _file: std::fs::File,
}

impl LimitLock {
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

struct LiftedLimit {
    limit: DailyLimit,
    _lock: Option<LimitLock>,
}

impl Drop for LiftedLimit {
    fn drop(&mut self) {
        let _ = self.limit.put_back();
    }
}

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
        return;
    };
    let _ = limit.put_back();
}

/// Restore the 24h restore-point limit left lifted by a crashed run, unless another instance holds the lock.
pub fn put_back_daily_limit() {
    let lock_dir = default_limit_lock_dir();
    put_back_if_unlocked(&lock_dir, true, || DailyLimit::of_this_windows(false));
}

async fn create_system_restore_point(description: &str) -> RestorePointResult {
    let script = checkpoint_script(description);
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

type RestorePointFuture = Pin<Box<dyn Future<Output = RestorePointResult> + Send>>;

/// Seam for pre-repair restore point creation; defaults to inert.
#[derive(Debug, Clone, Copy)]
pub struct RestorePointService {
    checkpoint: fn(String) -> RestorePointFuture,
    live: bool,
}

impl RestorePointService {
    pub fn real() -> Self {
        fn checkpoint(description: String) -> RestorePointFuture {
            Box::pin(async move { create_system_restore_point(&description).await })
        }
        Self {
            checkpoint,
            live: true,
        }
    }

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

pub const LIST_SCRIPT: &str = r#"
        Get-ComputerRestorePoint | Select-Object -Property SequenceNumber, Description, CreationTime | ForEach-Object {
            "$($_.SequenceNumber) | $($_.Description) | $($_.CreationTime)"
        }
    "#;

const TIME_FORMAT: &str = "%d %b %Y, %H:%M";

/// Parse a WMI datetime (`yyyymmddHHMMSS.mmmmmmsUUU`) into UTC.
pub fn parse_wmi_datetime(text: &str) -> Option<DateTime<Utc>> {
    let text = text.trim();
    if text.len() != 25 || !text.is_ascii() || &text[14..15] != "." {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u32> {
        let digits = &text[from..to];
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten()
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePoint {
    pub sequence: u32,
    pub description: String,
    pub created: Option<DateTime<Utc>>,
    creation_time: String,
}

impl RestorePoint {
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

    pub fn time_in<Tz: TimeZone>(&self, zone: &Tz) -> String
    where
        Tz::Offset: Display,
    {
        match self.created {
            Some(created) => created.with_timezone(zone).format(TIME_FORMAT).to_string(),
            None => self.creation_time.clone(),
        }
    }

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

pub fn parse_restore_points(stdout: &str) -> Vec<RestorePoint> {
    stdout.lines().filter_map(RestorePoint::parse).collect()
}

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

    const CAPTURED: &str =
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
    fn st(l: &DailyLimit) -> (Option<u32>, Option<String>) {
        (
            l.limit.get_value(CREATION_FREQUENCY).ok(),
            l.note.get_value(FREQUENCY_BEFORE).ok(),
        )
    }

    #[tokio::test]
    async fn parsers_script_and_seams() {
        for (inp, want, prot) in [
            ("WINMEDIC_RP:CREATED", O::Created, true),
            ("WINMEDIC_RP:THROTTLED", O::Throttled, false),
            ("WINMEDIC_RP:UNVERIFIED", O::Unverified, false),
            ("WINMEDIC_RP:SEQ:11:12", O::Created, true),
            ("WINMEDIC_RP:SEQ:12:12", O::Throttled, false),
            ("WINMEDIC_RP:SEQ:UNREADABLE:12", O::Unverified, false),
        ] {
            let out = parse_checkpoint_output(inp);
            assert!(out == want && out.is_protected() == prot, "{inp}");
        }
        assert!(matches!(parse_checkpoint_output("Erfolg"), O::Failed(_)));

        let pts = parse_restore_points(CAPTURED);
        assert_eq!(pts.len(), 7);
        assert_eq!(pts[0].created, Some(utc("2026-10-08T17:15:52.483597Z")));
        assert_eq!(settings_lines(CAPTURED).len(), 7);
        assert_eq!(
            parse_wmi_datetime("20261009221311.500000+120"),
            Some(utc("2026-10-09T20:13:11.5Z"))
        );
        assert_eq!(parse_wmi_datetime("20261309221311.500000-000"), None);

        let inj = checkpoint_script("WinMedic O'Brien $(whoami)");
        assert!(inj.contains("'WinMedic O''Brien $(whoami)'"));
        assert!(!inj.contains("SystemRestorePointCreationFrequency"));
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&inj).await, 0);

        let def = RestorePointService::default();
        assert!(!def.is_live() && RestorePointService::real().is_live());
        assert_eq!(def.create("B").await.outcome, O::NotRequested);
        assert!(
            crate::utils::test_guard::integration_test_lines_mentioning(
                "RestorePointService::real"
            )
            .is_empty()
        );
        assert!(
            RestorePointResult::from_outcome("B", O::Created)
                .audit_details(Duration::from_millis(12_500))
                .ends_with("(13 s)")
        );
    }

    #[cfg(windows)]
    #[test]
    fn daily_limit_crash_recovery_lock_and_junctions() {
        use std::os::windows::process::CommandExt;
        let lifted = daily_limit("unset").lift().unwrap();
        assert_eq!(st(&lifted.limit), (Some(0), Some(NOT_SET.into())));
        drop(lifted);
        assert_eq!(st(&daily_limit("unset")), (None, None));

        let killed = daily_limit("killed");
        killed
            .limit
            .set_value(CREATION_FREQUENCY, &1440u32)
            .unwrap();
        std::mem::forget(killed.lift().unwrap());
        let l2 = daily_limit("killed").lift().unwrap();
        assert_eq!(st(&l2.limit), (Some(0), Some("1440".into())));
        std::mem::forget(l2);
        daily_limit("killed").put_back().unwrap();
        assert_eq!(st(&daily_limit("killed")), (Some(1440), None));

        let base = crate::utils::test_tmp::TempDir::new("rp_lock");
        let ldir = base.create_dir("lock");
        let hive = format!("race_{}", std::process::id());
        daily_limit(&hive)
            .limit
            .set_value(CREATION_FREQUENCY, &1440u32)
            .unwrap();
        let held = daily_limit(&hive)
            .lift_with_lock(LimitLock::try_acquire_in(&ldir, false).unwrap())
            .unwrap();
        put_back_if_unlocked(&ldir, false, || Some(daily_limit(&hive)));
        assert_eq!(st(&daily_limit(&hive)), (Some(0), Some("1440".into())));
        drop(held);
        assert_eq!(st(&daily_limit(&hive)), (Some(1440), None));

        let victim = base.create_dir("victim");
        let jdir = base.join("jdir");
        let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
        assert!(
            std::process::Command::new(&cmd)
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&jdir)
                .arg(&victim)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            LimitLock::try_acquire_in(&jdir, false).is_none()
                && !victim.join(LIMIT_LOCK_FILE_NAME).exists()
        );
        let udir = base.create_dir("udir");
        assert!(LimitLock::try_acquire_in(&udir, true).is_none());
        let h = LimitLock::try_acquire_in(&udir, false).unwrap();
        assert!(
            LimitLock::try_acquire_in(&udir, false).is_none()
                && std::fs::rename(&udir, base.join("moved")).is_err()
        );
        drop(h);
        let _ = std::fs::remove_dir(&jdir);
    }
}
