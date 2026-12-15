//! Registry backups a rollback can trust.
//!
//! Before a repair changes a registry key, `reg export` writes the key to a
//! `.reg` file in `%ProgramData%\WinMedic\backups`, and a rollback runs
//! `reg import` on that file with Administrator rights. So a rollback must
//! import exactly the bytes WinMedic exported, and only for the key it backed
//! up.
//!
//! Each backup is anchored in `HKLM\SOFTWARE\WinMedic\Backups`, which only
//! Administrators and SYSTEM can change: one key per file, holding the key
//! that was backed up and the SHA-256 of the file. The file is held open from
//! the moment it is read until `reg import` is done with it, so it cannot
//! change in between. The folders above the backup folder may belong to
//! anyone: they decide whether a backup is still there, not whether it is
//! genuine.

use crate::utils::acl::{self, Part};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{self, RegValue};
use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

/// The first line of every file `reg export` writes.
const REG_EXPORT_SIGNATURE: &str = "Windows Registry Editor Version 5.00";

/// The key below `HKEY_LOCAL_MACHINE` that holds the anchors;
/// `--uninstall --purge` deletes it.
pub const MACHINE_KEY: &str = r"SOFTWARE\WinMedic";

/// The key, below [`MACHINE_KEY`] or at the top of a test's hive, with one
/// key per backup, named like its file.
const ANCHORS: &str = "Backups";

/// The registry hive file that stands in for [`MACHINE_KEY`] in any folder
/// other than the real one.
const HIVE_FILE: &str = "anchors.dat";

/// Where the registry backups are kept: `%ProgramData%\WinMedic\backups`,
/// a folder WinMedic creates so that only Administrators and SYSTEM can
/// change it.
///
/// Older versions kept them in `%APPDATA%`, which every program the user runs
/// can write to. Nothing anchors those, so they are neither listed nor
/// imported.
pub fn default_backup_dir() -> PathBuf {
    program_data().join("WinMedic").join("backups")
}

/// `C:\ProgramData`, wherever this Windows keeps it. Asked from Windows rather
/// than read from `%ProgramData%`, which each account can set for itself.
#[cfg(windows)]
pub(crate) fn program_data() -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

    let mut path: *mut u16 = std::ptr::null_mut();
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut path) };
    let found = (status >= 0 && !path.is_null()).then(|| {
        let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        PathBuf::from(std::ffi::OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path, len)
        }))
    });
    // Freed even after a failure, as the documentation asks.
    unsafe { CoTaskMemFree(path as *const std::ffi::c_void) };
    found.unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

#[cfg(not(windows))]
pub(crate) fn program_data() -> PathBuf {
    PathBuf::from(r"C:\ProgramData")
}

/// A backup, as its anchor records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    /// The name of the file, which is also the name of its anchor.
    pub id: String,
    pub timestamp: String,
    pub description: String,
    pub key_path: String,
    pub file_path: String,
}

/// A backup's anchor: its record, and the SHA-256 of the file as WinMedic
/// wrote it.
struct Anchor {
    record: BackupRecord,
    sha256: String,
}

impl Anchor {
    /// The anchor `key` of the backup `id` in the folder `dir`.
    fn read(key: &RegKey, id: &str, dir: &Path) -> std::io::Result<Self> {
        Ok(Self {
            sha256: key.get_value("Sha256")?,
            record: BackupRecord {
                id: id.to_string(),
                timestamp: key.get_value("Time")?,
                description: key.get_value("Description")?,
                key_path: key.get_value("Key")?,
                file_path: dir.join(id).to_string_lossy().into_owned(),
            },
        })
    }
}

pub struct RegBackupManager {
    backup_dir: PathBuf,
    /// The hive file that holds the anchors of a folder other than the real
    /// one; `None` for the real folder, whose anchors are in
    /// `HKLM\SOFTWARE\WinMedic`.
    hive: Option<PathBuf>,
    /// Whether the folder, each new file and each anchor count only while
    /// nobody but Administrators and SYSTEM can change them. True for the
    /// real folder; a test's folder belongs to the account running it.
    checked: bool,
}

impl Default for RegBackupManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RegBackupManager {
    pub fn new() -> Self {
        Self::with_dir(default_backup_dir())
    }

    /// Construct a manager rooted at an explicit directory.
    ///
    /// This is the seam tests use so they operate on a sandbox instead of the
    /// real `%ProgramData%\WinMedic\backups` and `HKLM\SOFTWARE\WinMedic`: any
    /// other folder keeps its anchors in a hive file of its own. Modules pass
    /// the real folder on as they got it from [`Self::new`].
    ///
    /// Building one touches nothing; the folder is created by the first
    /// backup. Modules build a manager to learn where backups go, so every
    /// test that built one created the real folder.
    pub fn with_dir(backup_dir: PathBuf) -> Self {
        let real = backup_dir == default_backup_dir();
        Self {
            hive: (!real).then(|| backup_dir.join(HIVE_FILE)),
            checked: real,
            backup_dir,
        }
    }

    /// For tests: a folder whose permissions, and those of its anchors, are
    /// checked like the real ones'.
    #[cfg(test)]
    fn checked_at(backup_dir: PathBuf) -> Self {
        Self {
            checked: true,
            ..Self::with_dir(backup_dir)
        }
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// The backup folder, created if it is missing, opened so that nobody can
    /// rename or remove it or a folder above it while the handle is open; and
    /// the path Windows resolves it to.
    ///
    /// Only a folder that nobody but Administrators and SYSTEM can change is
    /// written into: whoever can add or replace a file in it could swap a
    /// backup before WinMedic hashes it. One that someone else made is not
    /// taken over, since links of theirs may be in it and handles of theirs
    /// may still be open.
    fn open_folder_to_write(&self) -> Result<(File, PathBuf), String> {
        let unusable = |why: String| {
            format!(
                "The backup folder {} cannot be used: {why}",
                self.backup_dir.display()
            )
        };
        // When checking permissions on the real backup tree (`%ProgramData%\WinMedic\backups`),
        // create, pin, and verify the non-root parent (`%ProgramData%\WinMedic`)
        // with `Part::Store` BEFORE creating `self.backup_dir`. Otherwise an
        // unprivileged user who pre-created an empty regular `WinMedic` folder
        // (permitted by `C:\ProgramData`'s `Users: AD`) could have `backups`
        // created inside a user-owned folder or race `FSCTL_SET_REPARSE_POINT`.
        let _parent_guard = if self.checked
            && let Some(parent) = self.backup_dir.parent().filter(|p| p.parent().is_some())
        {
            acl::create_admin_only_dir(parent).map_err(unusable)?;
            let (parent_handle, parent_real) = open_held(parent, true).map_err(unusable)?;
            #[cfg(windows)]
            if !acl::same_final_path(parent, &parent_real) {
                return Err(unusable(format!(
                    "its parent {} leads to {} through a link or junction",
                    parent.display(),
                    parent_real.display()
                )));
            }
            if let Some(who) =
                acl::who_else_can_change_file(&parent_handle, Part::Store).map_err(|e| {
                    unusable(format!(
                        "the permissions of {} could not be read ({e})",
                        parent.display()
                    ))
                })?
            {
                return Err(unusable(format!(
                    "{who} can change {}; delete that folder, then repair again",
                    parent.display()
                )));
            }
            Some(parent_handle)
        } else {
            None
        };

        let created = if self.checked {
            acl::create_admin_only_dir(&self.backup_dir)
        } else {
            create_dir_all_no_follow(&self.backup_dir)
        };
        created.map_err(unusable)?;
        let (folder, real) = open_held(&self.backup_dir, true).map_err(unusable)?;
        #[cfg(windows)]
        if !acl::same_final_path(&self.backup_dir, &real) {
            return Err(unusable(format!(
                "it leads to {} through a link or junction",
                real.display()
            )));
        }
        if self.checked
            && let Some(who) = acl::who_else_can_change_file(&folder, Part::Store)
                .map_err(|e| unusable(format!("its permissions could not be read ({e})")))?
        {
            return Err(unusable(format!(
                "{who} can change it; delete that folder, then repair again"
            )));
        }
        Ok((folder, real))
    }

    /// Export a Windows Registry Key into a standard .reg backup file before modification
    pub async fn export_key(
        &self,
        key_path: &str,
        description: &str,
    ) -> Result<BackupRecord, String> {
        self.export_key_with(&SystemCommandRunner::new(), key_path, description)
            .await
    }

    /// [`Self::export_key`] through `runner`, so a module's tests can answer
    /// `reg export` instead of running it.
    pub async fn export_key_with(
        &self,
        runner: &dyn CommandRunner,
        key_path: &str,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let now = Local::now();
        let safe_key = sanitize_filename_part(key_path, 120);
        // Held until the file is anchored, so the folder stays where it is.
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!("reg_{}_{safe_key}", now.format("%Y%m%d_%H%M%S")),
            "reg",
        );
        let file = real.join(&name);

        let output = runner
            .run(
                "reg.exe",
                &["export", key_path, &file.to_string_lossy(), "/y"],
                Duration::from_secs(15),
            )
            .await?;

        if !output.success {
            return Err(format!(
                "Registry export failed: {} ({})",
                output.stderr, output.stdout
            ));
        }
        self.keep(&real, name, key_path, description, now)
    }

    /// Back up one value of `key_path` - a `REG_DWORD`, or text: `REG_SZ`,
    /// `REG_EXPAND_SZ`, `REG_MULTI_SZ` - into a `.reg` file that holds that
    /// value alone.
    ///
    /// Some values sit in keys far too large to export, or among values a
    /// rollback must not turn back: `SvcHostSplitThresholdInKB` is directly
    /// in `HKLM\SYSTEM\CurrentControlSet\Control`, and importing that whole
    /// key would turn back every other change made in it since; a graphics
    /// card's driver key holds the paths of its drivers, which the next
    /// driver update rewrites. The file is written the way `reg export`
    /// writes one - UTF-16 with a byte order mark, the signature line, the
    /// key, the value - so a rollback imports it like any other backup, and
    /// it sets this value and nothing else.
    ///
    /// A number is taken from `reg query`. Text is not: `reg query` prints
    /// in the console's code page, which turns what it cannot show into `?`
    /// or into a look-alike (`Ł` into `L`, a full-width `Ｃ` into `C`), and a
    /// backup of what it printed could put back a path that was never there.
    /// Text is cut, line for line, from `reg export` of the key, which writes
    /// UTF-16. That export goes into the backup folder, where nobody else can
    /// change it while it is read, and is deleted again; it is never kept.
    pub async fn export_value_with(
        &self,
        runner: &dyn CommandRunner,
        key_path: &str,
        value_name: &str,
        description: &str,
    ) -> Result<BackupRecord, String> {
        // On a live Windows runner, read the value directly through UTF-16
        // `winreg` (`RegQueryValueExW`) so non-OEM Unicode value names (such as
        // Vulkan ICD manifest paths containing `Ł`, Cyrillic, or CJK) are never
        // mangled by `reg.exe query`'s console code page. Mock runners have no
        // real registry and continue through `registry::query_value`.
        let value = {
            #[cfg(windows)]
            let live = runner.registry_string_values(key_path).is_some();
            #[cfg(not(windows))]
            let live = false;

            if live {
                #[cfg(windows)]
                {
                    let owned_key = key_path.to_string();
                    let owned_name = value_name.to_string();
                    tokio::task::spawn_blocking(move || read_value_winreg(&owned_key, &owned_name))
                        .await
                        .map_err(|e| format!("Registry value read failed: {e}"))??
                }
                #[cfg(not(windows))]
                {
                    unreachable!()
                }
            } else {
                registry::query_value(runner, key_path, value_name).await?
            }
        }
        .ok_or_else(|| format!("{key_path}\\{value_name} does not exist"))?;
        let number = match value.kind.as_str() {
            "REG_DWORD" => Some(dword_export(key_path, &value)?),
            "REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ" => None,
            other => {
                return Err(format!(
                    "{} is {other} {}, which is not backed up on its own",
                    value.name, value.data
                ));
            }
        };

        let now = Local::now();
        let safe_key = sanitize_filename_part(key_path, 100);
        let safe_value = sanitize_filename_part(value_name, 40);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!(
                "reg_{}_{safe_key}_{safe_value}",
                now.format("%Y%m%d_%H%M%S")
            ),
            "reg",
        );
        let export = match number {
            Some(export) => export,
            None => self
                .text_from_export(runner, &real, key_path, &value.name)
                .await
                .map_err(|e| {
                    format!("{key_path}\\{value_name} could not be cut from reg export: {e}")
                })?,
        };
        let file = real.join(&name);
        if let Err(e) = write_new(&file, &export) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep(&real, name, key_path, description, now)
    }

    /// Back up one already-read `REG_DWORD` value directly into an anchored
    /// `.reg` file without invoking `reg.exe` (used when `DisableRegistryTools`
    /// prevents `reg.exe` from running).
    pub fn backup_dword_value(
        &self,
        key_path: &str,
        value_name: &str,
        value: u32,
        description: &str,
    ) -> Result<BackupRecord, String> {
        let key_path = key_path.trim_end_matches('\\');
        let export = registry::format_dword_reg_export(key_path, value_name, value);
        let now = Local::now();
        let safe_key = sanitize_filename_part(key_path, 100);
        let safe_value = sanitize_filename_part(value_name, 40);
        let (_folder, real) = self.open_folder_to_write()?;
        let name = free_name(
            &real,
            &format!(
                "reg_{}_{safe_key}_{safe_value}",
                now.format("%Y%m%d_%H%M%S")
            ),
            "reg",
        );
        let file = real.join(&name);
        if let Err(e) = write_new(&file, &export) {
            return Err(format!("{} could not be written: {e}", file.display()));
        }
        self.keep(&real, name, key_path, description, now)
    }

    /// `value_name` of `key_path` as `reg export` writes it, cut from an export
    /// of the key into `folder` (the backup folder, held) that is deleted
    /// again whatever happens.
    async fn text_from_export(
        &self,
        runner: &dyn CommandRunner,
        folder: &Path,
        key_path: &str,
        value_name: &str,
    ) -> Result<Vec<u8>, String> {
        let temp = folder.join(format!(
            "export_{}_{}.tmp",
            std::process::id(),
            Local::now().format("%Y%m%d_%H%M%S_%f")
        ));
        let exported = runner
            .run(
                "reg.exe",
                &["export", key_path, &temp.to_string_lossy(), "/y"],
                Duration::from_secs(15),
            )
            .await;
        let read = match exported {
            Ok(out) if out.success => self.read_written(&temp),
            Ok(out) => Err(format!(
                "reg export failed (exit code {:?}): {}",
                out.exit_code,
                [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
            )),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&temp);
        cut_value(&read?, key_path, value_name)
    }

    /// Anchor the backup `name` that was just written into the folder `real`,
    /// or remove it.
    fn keep(
        &self,
        real: &Path,
        name: String,
        key_path: &str,
        description: &str,
        now: DateTime<Local>,
    ) -> Result<BackupRecord, String> {
        let file = real.join(&name);
        let kept = self.read_written(&file).and_then(|bytes| {
            let record = BackupRecord {
                file_path: self.backup_dir.join(&name).to_string_lossy().into_owned(),
                id: name,
                timestamp: now.format("%Y-%m-%d %H:%M:%S").to_string(),
                description: description.to_string(),
                key_path: key_path.to_string(),
            };
            self.anchor(&record, &sha256(&bytes)).map(|()| record)
        });
        if kept.is_err() {
            let _ = std::fs::remove_file(&file);
        }
        kept.map_err(|why| format!("The backup was not kept: {why}"))
    }

    /// What the file just written at `path` holds, read through a handle that
    /// keeps everyone from changing it meanwhile. In the real folder nobody
    /// but Administrators and SYSTEM may be able to change it, or it could
    /// have changed before it was opened.
    fn read_written(&self, path: &Path) -> Result<Vec<u8>, String> {
        let (file, bytes) = read_held(path)?;
        if self.checked
            && let Some(who) = acl::who_else_can_change_file(&file, Part::File).map_err(|e| {
                format!(
                    "the permissions of {} could not be read ({e})",
                    path.display()
                )
            })?
        {
            return Err(format!("{who} can change {}", path.display()));
        }
        Ok(bytes)
    }

    /// The key that holds the anchors, created if it is missing.
    fn create_anchors(&self) -> std::io::Result<RegKey> {
        let root = match &self.hive {
            Some(hive) => RegKey::load_app_key(hive, false)?,
            // A test that got here would change the anchors of the PC it runs on.
            None if cfg!(test) => return Err(std::io::Error::other("tests never write to HKLM")),
            None => acl::create_admin_only_key(MACHINE_KEY)?,
        };
        root.create_subkey(ANCHORS).map(|(key, _)| key)
    }

    /// The key that holds the anchors; `None` while there is none.
    fn open_anchors(&self) -> std::io::Result<Option<RegKey>> {
        let root = match &self.hive {
            Some(hive) if !hive.exists() => return Ok(None),
            Some(hive) => RegKey::load_app_key(hive, false),
            // A test that got here would read the anchors of the PC it runs on.
            None if cfg!(test) => return Ok(None),
            None => RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(MACHINE_KEY),
        };
        match root.and_then(|root| root.open_subkey(ANCHORS)) {
            Ok(key) => Ok(Some(key)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Where the anchors are, for messages.
    fn anchors_name(&self) -> String {
        match &self.hive {
            Some(hive) => format!(r"{}\{ANCHORS}", hive.display()),
            None => format!(r"HKLM\{MACHINE_KEY}\{ANCHORS}"),
        }
    }

    /// Why the anchor `key` is not to be trusted: someone besides
    /// Administrators and SYSTEM can change it. Only asked of the real
    /// anchors.
    fn untrusted(&self, key: &RegKey) -> Option<String> {
        if !self.checked {
            return None;
        }
        match acl::who_else_can_change_key(key) {
            Ok(None) => None,
            Ok(Some(who)) => Some(format!(
                "{who} can change its anchor in {}",
                self.anchors_name()
            )),
            Err(e) => Some(format!(
                "the permissions of its anchor in {} could not be read ({e})",
                self.anchors_name()
            )),
        }
    }

    /// Record `record` and the SHA-256 of its file where only Administrators
    /// and SYSTEM can change them.
    fn anchor(&self, record: &BackupRecord, sha256: &str) -> Result<(), String> {
        let failed = |e: std::io::Error| {
            format!(
                "its anchor in {} could not be written ({e})",
                self.anchors_name()
            )
        };
        let anchors = self.create_anchors().map_err(failed)?;
        let (key, _) = anchors.create_subkey(&record.id).map_err(failed)?;
        let written = match self.untrusted(&key) {
            Some(why) => Err(why),
            None => [
                ("Key", record.key_path.as_str()),
                ("Sha256", sha256),
                ("Time", record.timestamp.as_str()),
                ("Description", record.description.as_str()),
            ]
            .iter()
            .try_for_each(|(name, value)| key.set_value(name, value))
            .map_err(failed),
        };
        if written.is_err() {
            drop(key);
            let _ = anchors.delete_subkey(&record.id);
        }
        written
    }

    /// The anchor of the backup `id`. The real one counts only while nobody
    /// but Administrators and SYSTEM can change it.
    fn anchor_of(&self, id: &str) -> Result<Anchor, String> {
        let missing = || format!("it has no anchor in {}", self.anchors_name());
        let unreadable =
            |e: std::io::Error| format!("{} could not be read ({e})", self.anchors_name());
        let anchors = self
            .open_anchors()
            .map_err(unreadable)?
            .ok_or_else(missing)?;
        let key = anchors.open_subkey(id).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => missing(),
            _ => unreadable(e),
        })?;
        if let Some(why) = self.untrusted(&key) {
            return Err(why);
        }
        Anchor::read(&key, id, &self.backup_dir)
            .map_err(|e| format!("its anchor in {} is incomplete ({e})", self.anchors_name()))
    }

    /// Import / restore a .reg file from the backup folder.
    pub async fn restore_key(&self, file_path: &str) -> Result<String, String> {
        self.restore_key_with(&SystemCommandRunner::new(), file_path)
            .await
    }

    /// [`Self::restore_key`] through `runner`.
    ///
    /// `reg import` writes whatever the file says with WinMedic's
    /// Administrator rights. So the file is imported only when it is in the
    /// backup folder, its anchor is there and trusted, it hashes to what the
    /// anchor recorded, and it holds nothing but the anchored key and the
    /// keys below it. It is held open until `reg import` is done, so it
    /// cannot change after it was checked.
    pub async fn restore_key_with(
        &self,
        runner: &dyn CommandRunner,
        file_path: &str,
    ) -> Result<String, String> {
        let refused = |why: String| format!("{file_path} was not imported: {why}.");
        let path = Path::new(file_path);
        let id = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|_| path.parent() == Some(self.backup_dir.as_path()))
            .ok_or_else(|| refused(format!("it is not in {}", self.backup_dir.display())))?;
        let anchor = self.anchor_of(id).map_err(refused)?;
        let (_folder, real) = open_held(&self.backup_dir, true).map_err(refused)?;
        #[cfg(windows)]
        if !acl::same_final_path(&self.backup_dir, &real) {
            return Err(refused(format!(
                "{} leads to {} through a link or junction",
                self.backup_dir.display(),
                real.display()
            )));
        }
        let file = real.join(id);
        let (_held, bytes) = read_held(&file).map_err(refused)?;
        if sha256(&bytes) != anchor.sha256 {
            return Err(refused(
                "it is not the file WinMedic wrote, its content has changed since".to_string(),
            ));
        }
        check_contents(&bytes, &anchor.record.key_path).map_err(refused)?;

        let output = runner
            .run(
                "reg.exe",
                &["import", &file.to_string_lossy()],
                Duration::from_secs(15),
            )
            .await?;

        if output.success {
            Ok(format!("Successfully restored registry from {}", file_path))
        } else {
            Err(format!(
                "Registry import failed: {} ({})",
                output.stderr, output.stdout
            ))
        }
    }

    /// Every anchored backup, oldest first; none if the anchors cannot be
    /// read.
    ///
    /// For display: a rollback reads the anchor again and checks it.
    pub fn list_backups(&self) -> Vec<BackupRecord> {
        let Ok(Some(anchors)) = self.open_anchors() else {
            return Vec::new();
        };
        let mut records: Vec<BackupRecord> = anchors
            .enum_keys()
            .flatten()
            .filter_map(|id| {
                let key = anchors.open_subkey(&id).ok()?;
                Anchor::read(&key, &id, &self.backup_dir).ok()
            })
            .map(|anchor| anchor.record)
            .collect();
        records.sort_by(|a, b| (&a.timestamp, &a.id).cmp(&(&b.timestamp, &b.id)));
        records
    }

    /// Reserve a non-colliding file path inside the backup folder while holding
    /// the folder open without `FILE_SHARE_DELETE`, for external tools such as
    /// `bcdedit.exe /export` that write the backup file directly.
    pub fn reserve_file_path(
        &self,
        stem: &str,
        extension: &str,
    ) -> Result<(File, PathBuf), String> {
        let (folder, real) = self.open_folder_to_write()?;
        let name = free_name(&real, stem, extension);
        Ok((folder, real.join(name)))
    }

    /// Write `bytes` into the backup folder as `name`, for a copy that
    /// WinMedic never reads back, such as the hosts file's. Its path is
    /// named like a backup's, from the folder as this manager was given it.
    ///
    /// A copy of that name that is there already stays: the new one gets a
    /// number, as [`free_name`] gives it.
    pub fn save_copy(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        let (_folder, real) = self.open_folder_to_write()?;
        let name = match name.rsplit_once('.') {
            Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => {
                free_name(&real, stem, extension)
            }
            _ => free_name(&real, name, ""),
        };
        let path = real.join(&name);
        write_new(&path, bytes)
            .map_err(|e| format!("{} could not be written ({e})", path.display()))?;
        Ok(self.backup_dir.join(name))
    }
}

/// Create `dir` and any missing parents without traversing a symlink or
/// directory junction on any component.
fn create_dir_all_no_follow(dir: &Path) -> Result<(), String> {
    let ancestors: Vec<&Path> = dir
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    for folder in ancestors.into_iter().rev() {
        match folder.symlink_metadata() {
            Ok(meta) => {
                #[cfg(windows)]
                let is_reparse = {
                    use std::os::windows::fs::MetadataExt;
                    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                    meta.file_type().is_symlink()
                        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                };
                #[cfg(not(windows))]
                let is_reparse = meta.file_type().is_symlink();
                if is_reparse {
                    return Err(format!("{} is a link", folder.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("{} is not a directory", folder.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(err) = std::fs::create_dir(folder)
                    && err.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(format!("{} could not be created ({err})", folder.display()));
                }
            }
            Err(e) => {
                return Err(format!("{} could not be inspected ({e})", folder.display()));
            }
        }
    }
    Ok(())
}

/// Read one named registry value directly via UTF-16 `winreg` (`RegQueryValueExW`),
/// preserving value names outside the OEM console code page.
#[cfg(windows)]
fn read_value_winreg(key_path: &str, value_name: &str) -> Result<Option<RegValue>, String> {
    use winreg::enums::{
        HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
        KEY_READ, KEY_WOW64_64KEY,
    };

    let (hive, subkey) = key_path
        .trim_end_matches('\\')
        .split_once('\\')
        .ok_or_else(|| format!("Invalid registry key path: {key_path}"))?;
    let root = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        "HKCC" | "HKEY_CURRENT_CONFIG" => HKEY_CURRENT_CONFIG,
        _ => return Err(format!("Unsupported registry hive in {key_path}")),
    };
    let key = match RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{key_path} could not be read: {e}")),
    };
    read_value_from_regkey(&key, value_name)
}

/// Read `value_name` from an open [`RegKey`] with lossless UTF-16 fidelity.
#[cfg(windows)]
fn read_value_from_regkey(key: &RegKey, value_name: &str) -> Result<Option<RegValue>, String> {
    use winreg::enums::RegType::{
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
    };
    use winreg::types::FromRegValue;

    let raw = match key.get_raw_value(value_name) {
        Ok(val) => val,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{value_name} could not be read: {e}")),
    };
    let (kind, data) = match raw.vtype {
        REG_DWORD => {
            let num = u32::from_reg_value(&raw)
                .map_err(|e| format!("{value_name} is not a valid REG_DWORD: {e}"))?;
            ("REG_DWORD".to_string(), format!("0x{num:x}"))
        }
        REG_SZ => (
            "REG_SZ".to_string(),
            String::from_reg_value(&raw).unwrap_or_default(),
        ),
        REG_EXPAND_SZ => (
            "REG_EXPAND_SZ".to_string(),
            String::from_reg_value(&raw).unwrap_or_default(),
        ),
        REG_MULTI_SZ => (
            "REG_MULTI_SZ".to_string(),
            Vec::<String>::from_reg_value(&raw)
                .map(|parts| parts.join(r"\0"))
                .unwrap_or_default(),
        ),
        REG_QWORD => {
            let num = u64::from_reg_value(&raw).unwrap_or(0);
            ("REG_QWORD".to_string(), format!("0x{num:x}"))
        }
        REG_BINARY => {
            let hex: String = raw.bytes.iter().map(|b| format!("{b:02x}")).collect();
            ("REG_BINARY".to_string(), hex)
        }
        other => (format!("{other:?}"), String::new()),
    };
    Ok(Some(RegValue {
        name: value_name.to_string(),
        kind,
        data,
    }))
}

/// Sanitize a registry key or value name for use inside a `.reg` filename.
///
/// Replaces all characters outside `[A-Za-z0-9._-]` (including NTFS-illegal
/// `:`, `*`, `?`, `"`, `<`, `>`, `|`, `\`, `/`, and control chars, which
/// would otherwise trigger NTFS Alternate Data Streams or export failures)
/// and caps length to `max_len` with an 8-hex-char SHA-256 suffix so long
/// keys sharing a prefix never exceed Windows' 255-char filename limit or
/// collide.
fn sanitize_filename_part(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', ' ']);
    let base = if trimmed.is_empty() { "key" } else { trimmed };
    if base.len() <= max_len {
        return base.to_string();
    }
    let suffix = &sha256(raw.as_bytes())[..8];
    let prefix_len = max_len.saturating_sub(9);
    let prefix = base[..prefix_len].trim_end_matches('.');
    format!("{prefix}_{suffix}")
}

/// `stem.extension` (or `stem` when `extension` is empty), or `stem_2...`,
/// `stem_3...` when `folder` holds a file of that name already.
///
/// A backup's name carries the time to the second. Two findings in the same
/// key are repaired a few hundred milliseconds apart, each after an export
/// of the whole key: the second export took the first one's name, replaced
/// its file and its anchor, and the only backup left had been taken after
/// the first deletion. No backup is ever written over another.
fn free_name(folder: &Path, stem: &str, extension: &str) -> String {
    let format_name = |number: u32| match (number, extension.is_empty()) {
        (1, true) => stem.to_string(),
        (1, false) => format!("{stem}.{extension}"),
        (n, true) => format!("{stem}_{n}"),
        (n, false) => format!("{stem}_{n}.{extension}"),
    };
    let mut number = 1;
    let mut name = format_name(number);
    while folder.join(&name).symlink_metadata().is_ok() {
        number += 1;
        name = format_name(number);
    }
    name
}

/// Write `bytes` to `path`, which must not exist yet. A file that could not
/// be written whole is removed: a partial file is not a backup.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut file = File::options().write(true).create_new(true).open(path)?;
    file.write_all(bytes).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

/// Delete `HKLM\SOFTWARE\WinMedic` with every anchor in it, for
/// `--uninstall --purge`; whether it was there.
pub fn delete_machine_anchors() -> Result<bool, String> {
    match RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(MACHINE_KEY) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// `bytes` hashed with SHA-256, in lower-case hex.
fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `path`, opened so that nobody can write, rename or delete it until the
/// handle is dropped, nor rename or remove a folder above it; and the path
/// Windows resolves it to. A folder stays open for files to be created and
/// deleted in it. `path` itself must not be a link: it is not followed.
fn open_held(path: &Path, folder: bool) -> Result<(File, PathBuf), String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let (share, flags) = if folder {
        (
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        )
    } else {
        (FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(share)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| format!("{} could not be opened ({e})", path.display()))?;
    let attributes = file
        .metadata()
        .map_err(|e| format!("{} could not be read ({e})", path.display()))?
        .file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("{} is a link", path.display()));
    }
    let real = final_path(&file)
        .map_err(|e| format!("the path of {} could not be read ({e})", path.display()))?;
    Ok((file, real))
}

/// The path of the file or folder `file` is open on, with every link on the
/// way resolved, without the `\\?\` in front.
fn final_path(file: &File) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let mut buffer = vec![0u16; 512];
    loop {
        // Flags 0: the normalized name, with a drive letter.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        match len {
            0 => return Err(std::io::Error::last_os_error()),
            len if len < buffer.len() => {
                buffer.truncate(len);
                let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer));
                return Ok(acl::plain(&path));
            }
            // Too small: `len` is the size it needs, its NUL included.
            len => buffer.resize(len, 0),
        }
    }
}

/// The file at `path`, held as [`open_held`] holds it, and what it holds. It
/// must be at `path` itself, not reached through a link.
fn read_held(path: &Path) -> Result<(File, Vec<u8>), String> {
    let (mut file, real) = open_held(path, false)?;
    let same = real
        .to_string_lossy()
        .eq_ignore_ascii_case(&path.to_string_lossy());
    if !same {
        return Err(format!("{} leads to {}", path.display(), real.display()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("{} could not be read ({e})", path.display()))?;
    Ok((file, bytes))
}

/// Why `reg import` of `bytes` would write more than the key `key_path` and
/// the keys below it, or import something other than what `reg export`
/// wrote.
///
/// `reg export` writes UTF-16 with a byte order mark, the line
/// [`REG_EXPORT_SIGNATURE`], and then each key as a `[HKEY_...\path]` line
/// followed by its values. A value goes to the key of the last such line, so
/// the key lines decide what an import writes to. A `[-...]` line deletes a
/// key; `reg export` never writes one.
fn check_contents(bytes: &[u8], key_path: &str) -> Result<(), String> {
    let text = reg_export_text(bytes).ok_or("it is not the UTF-16 text `reg export` writes")?;
    if text.contains('\0') {
        return Err("it contains a NUL character".to_string());
    }
    let key = key_name(key_path);
    if !key.contains('\\') {
        return Err(format!("its record names a whole root key, {key_path}"));
    }
    let below = format!("{key}\\");

    // Split at either, so that a line ended by a lone CR or LF counts too.
    let mut lines = text
        .split(['\r', '\n'])
        .filter(|line| !line.trim().is_empty());
    if lines.next() != Some(REG_EXPORT_SIGNATURE) {
        return Err(format!("it does not start with \"{REG_EXPORT_SIGNATURE}\""));
    }
    let mut in_key = false;
    for line in lines {
        let Some(header) = line.trim_start().strip_prefix('[') else {
            if !in_key {
                return Err(format!("\"{line}\" comes before the first key"));
            }
            continue;
        };
        let name = header
            .trim_end()
            .strip_suffix(']')
            .ok_or_else(|| format!("\"{line}\" is not a key"))?;
        if let Some(deleted) = name.strip_prefix('-') {
            return Err(format!("it deletes the key {deleted}"));
        }
        let named = key_name(name);
        if named != key && !named.starts_with(&below) {
            return Err(format!(
                "it writes to {name}, which is neither {key_path} nor a key below it"
            ));
        }
        in_key = true;
    }
    Ok(())
}

/// The text of a file `reg export` wrote: UTF-16 with a byte order mark.
fn reg_export_text(bytes: &[u8]) -> Option<String> {
    let body = bytes
        .strip_prefix(b"\xFF\xFE")
        .filter(|body| body.len() % 2 == 0)?;
    let units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16(&units).ok()
}

/// `text` as a `.reg` file holds it: UTF-16 with a byte order mark.
fn reg_export_bytes(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

/// What `reg export` writes for `key_path` if the number `value` were all it
/// held: the signature, the key and the value.
fn dword_export(key_path: &str, value: &RegValue) -> Result<Vec<u8>, String> {
    let number = value
        .number()
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| {
            format!(
                "{} is {} {}, not a number a REG_DWORD holds",
                value.name, value.kind, value.data
            )
        })?;
    let key = registry::expand_hive(key_path.trim_end_matches('\\'));
    let name = reg_quoted(&value.name);
    Ok(reg_export_bytes(&format!(
        "{REG_EXPORT_SIGNATURE}\r\n\r\n[{key}]\r\n{name}=dword:{number:08x}\r\n\r\n"
    )))
}

/// A `.reg` file that holds `value_name` of `key_path` alone, cut from
/// `export`, a file `reg export` wrote of that key: the signature, the key's
/// line and the value's lines, each as the export has them.
///
/// Refused when the key's own lines do not hold the value - a value of the
/// same name in a key below it is another value - and when the lines cannot
/// be all of it: a string not closed on its line, or a line that goes on with
/// nothing after it.
fn cut_value(export: &[u8], key_path: &str, value_name: &str) -> Result<Vec<u8>, String> {
    let text = reg_export_text(export).ok_or("reg export did not write UTF-16 text")?;
    let key = key_name(key_path);
    let starts = format!("{}=", reg_quoted(value_name));
    let mut lines = text.split("\r\n");
    let mut header = None;
    let mut first = None;
    let mut first_rest = None;
    for line in lines.by_ref() {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if header.is_some() {
                break;
            }
            if key_name(name) == key {
                header = Some(line);
            }
            continue;
        }
        if header.is_some()
            && let Some(rest) = strip_prefix_ignore_case(line, &starts)
        {
            first = Some(line);
            first_rest = Some(rest);
            break;
        }
    }
    let (Some(header), Some(first), Some(first_rest)) = (header, first, first_rest) else {
        return Err(format!(
            "reg export wrote no {value_name} directly under {key_path}"
        ));
    };

    let mut value = vec![first];
    while value.last().is_some_and(|line| line.ends_with('\\')) {
        match lines.next() {
            Some(next) if next.starts_with("  ") => value.push(next),
            _ => {
                return Err(format!(
                    "reg export broke off {value_name} in the middle of a line"
                ));
            }
        }
    }
    let string = first_rest.strip_prefix('"');
    let unclosed = string.is_some_and(|s| value.len() > 1 || !closes_string(s));
    if unclosed || value.iter().any(|line| line.contains(['\r', '\n', '\0'])) {
        return Err(format!(
            "reg export wrote {value_name} across lines a backup cannot cut"
        ));
    }
    Ok(reg_export_bytes(&format!(
        "{REG_EXPORT_SIGNATURE}\r\n\r\n{header}\r\n{}\r\n\r\n",
        value.join("\r\n")
    )))
}

/// Strip `prefix` from the start of `line` case-insensitively across full
/// Unicode (including characters like `İ` whose lowercase expansion changes
/// UTF-8 byte length), returning the remaining slice on a valid char boundary.
fn strip_prefix_ignore_case<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    if line.len() >= prefix.len()
        && line.is_char_boundary(prefix.len())
        && line[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        return Some(&line[prefix.len()..]);
    }
    let needle: Vec<char> = prefix.chars().flat_map(char::to_lowercase).collect();
    if needle.is_empty() {
        return Some(line);
    }
    let mut matched = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        for lower in ch.to_lowercase() {
            if needle.get(matched) != Some(&lower) {
                return None;
            }
            matched += 1;
        }
        if matched == needle.len() {
            return Some(&line[byte_idx + ch.len_utf8()..]);
        }
    }
    None
}

/// Whether the rest of a `"..."` string line ends with its closing quote: a
/// `"` after an even number of backslashes, which escape each other.
fn closes_string(rest: &str) -> bool {
    rest.strip_suffix('"')
        .is_some_and(|inside| inside.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 0)
}

/// `text` in quotes, with `\` and `"` escaped, as `.reg` files write names
/// and strings.
fn reg_quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""))
}

/// `path` with its root key spelt out, without a trailing backslash and in
/// lower case: the form in which two names of one key are equal.
fn key_name(path: &str) -> String {
    let path = path.trim_end_matches('\\');
    let (root, rest) = match path.split_once('\\') {
        Some((root, rest)) => (root, Some(rest)),
        None => (path, None),
    };
    let root = match root.to_ascii_uppercase().as_str() {
        "HKLM" => "HKEY_LOCAL_MACHINE",
        "HKCU" => "HKEY_CURRENT_USER",
        "HKCR" => "HKEY_CLASSES_ROOT",
        "HKU" => "HKEY_USERS",
        "HKCC" => "HKEY_CURRENT_CONFIG",
        _ => root,
    };
    match rest {
        Some(rest) => format!("{root}\\{rest}"),
        None => root.to_string(),
    }
    .to_lowercase()
}

/// A graphics card's driver key as `reg export` wrote it, and how to read and
/// change such an export, for other modules' tests.
#[cfg(test)]
pub(crate) mod test_support {
    /// The driver key of the development PC's graphics card.
    pub const DISPLAY_KEY: &str =
        r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000";

    /// `reg export` of [`DISPLAY_KEY`] on Windows 11, up to its second subkey.
    pub const DISPLAY_EXPORT: &[u8] =
        include_bytes!("../../tests/fixtures/files/reg_export_display_driver_key.bin");

    /// The text of a file `reg export` wrote.
    pub fn text_of(export: &[u8]) -> String {
        let units: Vec<u16> = export[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        String::from_utf16(&units).unwrap()
    }

    /// `text` encoded the way `reg export` writes it.
    pub fn utf16(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    /// The lines of the first value `name` in the text of an export, joined
    /// as they are.
    pub fn value_lines(text: &str, name: &str) -> String {
        let lines: Vec<&str> = text.split("\r\n").collect();
        let start = format!("\"{name}\"=");
        let first = lines
            .iter()
            .position(|line| line.starts_with(&start))
            .unwrap_or_else(|| panic!("no {name} in the export"));
        let mut last = first;
        while lines[last].ends_with('\\') {
            last += 1;
        }
        lines[first..=last].join("\r\n")
    }

    /// `text` as a one-string `REG_MULTI_SZ` after `prefix`, wrapped as `reg
    /// export` wraps a value it writes in hex: after the comma that makes a
    /// line longer than 76 characters.
    pub fn hex7_lines(prefix: &str, text: &str) -> String {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend([0, 0, 0, 0]);
        let mut out = String::from(prefix);
        let mut column = prefix.len();
        for (i, byte) in bytes.iter().enumerate() {
            out.push_str(&format!("{byte:02x}"));
            column += 2;
            if i + 1 < bytes.len() {
                out.push(',');
                column += 1;
                if column > 76 {
                    out.push_str("\\\r\n  ");
                    column = 2;
                }
            }
        }
        out
    }

    /// `export` with the multi-string `name` holding `path` alone, written as
    /// `reg export` writes it.
    pub fn with_path(export: &[u8], name: &str, path: &str) -> Vec<u8> {
        let text = text_of(export);
        let lines = value_lines(&text, name);
        let changed = hex7_lines(&format!("\"{name}\"=hex(7):"), path);
        utf16(&text.replacen(&lines, &changed, 1))
    }
}

#[cfg(test)]
#[path = "reg_backup_tests.rs"]
mod tests;

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};

    struct ScopedDir(PathBuf);

    impl ScopedDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "winmedic_regbackup_sec_{label}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for ScopedDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn parent_junction_is_rejected_before_creating_or_writing_backups() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let dir = ScopedDir::new("parent_junction");
        let victim = dir.0.join("victim");
        std::fs::create_dir(&victim).unwrap();
        let junction = dir.0.join("WinMedic");

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&junction)
                .arg(&victim)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");

        let backup_dir = junction.join("backups");
        let mgr = RegBackupManager::with_dir(backup_dir.clone());
        let runner = MockCommandRunner::new();
        runner.add_response("reg.exe export", CmdOutput::ok(""));

        let err = mgr
            .export_key_with(&runner, r"HKLM\SOFTWARE\WinMedicTest", "test")
            .await
            .unwrap_err();
        assert!(
            err.contains("is a link") || err.contains("link or junction"),
            "{err}"
        );
        assert!(runner.executed().is_empty());
        assert!(
            !victim.join("backups").exists(),
            "parent junction traversal must never create child dirs inside victim"
        );
        assert!(mgr.save_copy("hosts.bak", b"data").is_err());

        // Even if `backups` already existed inside `victim`, open_folder_to_write
        // must still reject it via parent reparse check + GetFinalPathNameByHandleW.
        std::fs::create_dir(victim.join("backups")).unwrap();
        let err_existing = mgr.save_copy("hosts.bak", b"data").unwrap_err();
        assert!(
            err_existing.contains("is a link") || err_existing.contains("link or junction"),
            "{err_existing}"
        );
        assert_eq!(
            std::fs::read_dir(victim.join("backups")).unwrap().count(),
            0
        );

        let _ = std::fs::remove_dir(&junction);
    }

    #[cfg(windows)]
    #[test]
    fn winreg_reads_and_exports_non_oem_unicode_value_names_losslessly() {
        let dir = ScopedDir::new("unicode_val");
        let root = RegKey::load_app_key(dir.0.join("unicode.dat"), false).unwrap();
        let (key, _) = root.create_subkey("Drivers").unwrap();

        let unicode_name = "C:\\Users\\\u{0141}ukasz\\\u{041a}\u{0438}\u{0440}\u{0438}\u{043b}\u{043b}\u{0438}\u{0446}\u{0430}\\\u{65e5}\u{672c}\u{8a9e}\\icd.json";
        key.set_value(unicode_name, &0u32).unwrap();

        let read = read_value_from_regkey(&key, unicode_name)
            .unwrap()
            .expect("Unicode value must be read losslessly");
        assert_eq!(read.name, unicode_name);
        assert_eq!(read.kind, "REG_DWORD");
        assert_eq!(read.number(), Some(0));

        let vulkan_key = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
        let bytes = dword_export(vulkan_key, &read).unwrap();
        assert_eq!(check_contents(&bytes, vulkan_key), Ok(()));
        let exported = reg_export_text(&bytes).unwrap();
        let escaped_name = reg_quoted(unicode_name);
        assert!(
            exported.contains(&format!("{escaped_name}=dword:00000000")),
            "{exported}"
        );

        // cut_value must also match Unicode value names cleanly in UTF-16 exports.
        let cut = cut_value(&bytes, vulkan_key, unicode_name).unwrap();
        assert_eq!(reg_export_text(&cut).unwrap(), exported);

        // Missing value returns Ok(None).
        assert_eq!(read_value_from_regkey(&key, "NoSuchValue").unwrap(), None);

        // Unicode case-folding that changes UTF-8 byte length (`İ` -> `i\u{307}`).
        let turkish_export = reg_export_bytes(
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Test]\r\n\"\u{0130}cd\"=\"ok\"\r\n\r\n",
        );
        let cut_turkish = cut_value(&turkish_export, r"HKLM\SOFTWARE\Test", "i\u{0307}cd").unwrap();
        assert!(
            reg_export_text(&cut_turkish)
                .unwrap()
                .contains("\"\u{0130}cd\"=\"ok\"")
        );

        drop((key, root));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn checked_open_folder_rejects_user_owned_parent_before_creating_backups() {
        let dir = ScopedDir::new("user_owned_parent");
        let parent = dir.0.join("WinMedic");
        std::fs::create_dir(&parent).unwrap();
        let backups = parent.join("backups");

        let mgr = RegBackupManager::checked_at(backups.clone());
        let runner = MockCommandRunner::new();
        runner.add_response("reg.exe export", CmdOutput::ok(""));

        let err = mgr
            .export_key_with(&runner, r"HKLM\SOFTWARE\WinMedicTest", "test")
            .await
            .unwrap_err();
        assert!(err.contains("cannot be used"), "{err}");
        assert!(err.contains("can change"), "{err}");
        assert!(
            !backups.exists(),
            "backups child directory must NOT be created inside a user-owned WinMedic parent"
        );
        assert!(runner.executed().is_empty());
    }

    #[tokio::test]
    async fn backup_dword_value_anchors_and_restores_without_reg_export() {
        let dir = ScopedDir::new("backup_dword_value");
        let mgr = RegBackupManager::with_dir(dir.0.join("backups"));
        let key = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

        let record = mgr
            .backup_dword_value(
                key,
                "DisableRegistryTools",
                2,
                "Before removing DisableRegistryTools",
            )
            .unwrap();
        assert_eq!(record.key_path, key);
        assert_eq!(record.description, "Before removing DisableRegistryTools");

        let bytes = std::fs::read(&record.file_path).unwrap();
        assert_eq!(&bytes[..2], b"\xFF\xFE");
        let text = reg_export_text(&bytes).unwrap();
        assert!(
            text.contains(r#""DisableRegistryTools"=dword:00000002"#),
            "{text}"
        );

        let listed = mgr.list_backups();
        assert_eq!(listed, vec![record.clone()]);

        let runner = MockCommandRunner::new();
        runner.add_response("reg.exe import", CmdOutput::ok(""));
        let restored = mgr
            .restore_key_with(&runner, &record.file_path)
            .await
            .unwrap();
        assert!(restored.contains("Successfully restored"), "{restored}");
        assert_eq!(runner.executed().len(), 1);
    }
}
