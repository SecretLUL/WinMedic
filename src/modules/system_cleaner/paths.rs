//! Filesystem root discovery and [`CleanerPaths`] seam for `system_cleaner`.

use crate::modules::system_cleaner::sweep::TEMP_FILE_MIN_AGE;
use crate::modules::system_cleaner::winsxs::{
    CachedWinSxSAnalysis, WINSXS_ANALYSIS_CACHE_FILE, WINSXS_ANALYSIS_SECONDS_FILE,
    WINSXS_PACKAGES_LEFT_FILE,
};
use crate::utils::fs_stats::{
    reached_without_link, read_to_string_bounded_no_follow, write_atomic_no_follow,
};
use crate::utils::known_folders;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Maximum accepted size for small WinSxS cache/note files (64 KiB).
const MAX_WINSXS_NOTE_BYTES: u64 = 64 * 1024;

/// Whether [`CleanerPaths`] permits validating cached `DISM /AnalyzeComponentStore`
/// results against the live Windows Component Based Servicing registry (#279).
///
/// Defaults to [`Self::Disabled`] so test seams (`inert`, `rooted_at`, `from_env`)
/// never read the host machine's `HKLM` CBS keys by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WinSxSCachePolicy {
    #[default]
    Disabled,
    LiveRegistry,
}

/// The Windows folder and `C:\ProgramData`, as Windows reports them, not as
/// `%SystemRoot%` and `%ProgramData%` say: see
/// [`crate::utils::cmd::windows_root`].
pub fn get_system_root() -> PathBuf {
    crate::utils::cmd::windows_root()
}

pub fn get_program_data() -> PathBuf {
    known_folders::program_data().unwrap_or_else(crate::safety::reg_backup::program_data)
}

pub fn get_local_app_data() -> PathBuf {
    known_folders::local_app_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default\AppData\Local"))
}

pub fn get_app_data() -> PathBuf {
    known_folders::roaming_app_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default\AppData\Roaming"))
}

pub fn get_user_profile() -> PathBuf {
    known_folders::user_profile().unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"))
}

pub fn discover_delivery_optimization_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root
            .join("SoftwareDistribution")
            .join("DeliveryOptimization"),
        sys_root
            .join("ServiceProfiles")
            .join("NetworkService")
            .join("AppData")
            .join("Local")
            .join("Microsoft")
            .join("Windows")
            .join("DeliveryOptimization")
            .join("Cache"),
    ]
}

/// The cache directories a Chromium profile keeps.
const CHROMIUM_CACHE_DIRS: &[&str] = &["Cache", "Code Cache", "GPUCache"];

/// Append every profile cache under a Chromium `User Data` root.
///
/// Chrome, Edge and Brave share this layout exactly: one directory per profile,
/// named `Default` or `Profile N`, each holding the same three caches. Only
/// directories matching those names are collected, so a stray folder somebody
/// dropped into `User Data` is never swept.
fn push_chromium_profile_caches(user_data: &Path, dirs: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(user_data) else {
        return;
    };
    for entry in entries.flatten() {
        let profile = entry.path();
        if !profile.is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name != "Default" && !name.starts_with("Profile ") {
            continue;
        }
        for cache in CHROMIUM_CACHE_DIRS {
            dirs.push(profile.join(cache));
        }
    }
}

/// Append the caches of every installed Opera flavour.
///
/// Opera is Chromium underneath but does not use a `User Data` root. Each
/// installed flavour — Opera Stable, Opera GX Stable, Opera One, Opera Crypto
/// Stable — gets its own directory under `Opera Software`, and that directory
/// *is* the profile. The flavours are enumerated rather than named, so one
/// Opera ships next needs no code change here.
///
/// Both roots are checked because the caches moved: current builds keep them
/// under LocalAppData, older ones under Roaming, and a machine that has been
/// upgraded still has the old directory sitting there.
fn push_opera_caches(local_app_data: &Path, app_data: &Path, dirs: &mut Vec<PathBuf>) {
    for base in [local_app_data, app_data] {
        if base.as_os_str().is_empty() {
            continue;
        }
        let root = base.join("Opera Software");
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let flavour = entry.path();
            if !flavour.is_dir() {
                continue;
            }
            for cache in CHROMIUM_CACHE_DIRS {
                dirs.push(flavour.join(cache));
            }
        }
    }
}

pub fn discover_browser_cache_dirs(local_app_data: &Path, app_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    // Chrome, Edge and Brave, all three on the same `User Data` layout.
    if !local_app_data.as_os_str().is_empty() {
        for user_data in [
            local_app_data
                .join("Google")
                .join("Chrome")
                .join("User Data"),
            local_app_data
                .join("Microsoft")
                .join("Edge")
                .join("User Data"),
            local_app_data
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data"),
        ] {
            push_chromium_profile_caches(&user_data, &mut dirs);
        }
    }

    push_opera_caches(local_app_data, app_data, &mut dirs);

    // Firefox keeps one `cache2` per profile, and the profile root moved
    // between releases, so both locations are enumerated.
    for base in [local_app_data, app_data] {
        if base.as_os_str().is_empty() {
            continue;
        }
        let ff_root = base.join("Mozilla").join("Firefox").join("Profiles");
        let Ok(entries) = std::fs::read_dir(&ff_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let profile = entry.path();
            if profile.is_dir() {
                dirs.push(profile.join("cache2"));
            }
        }
    }

    dirs
}

pub fn discover_setup_log_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root.join("Panther"),
        sys_root.join("Logs").join("CBS"),
        sys_root.join("Logs").join("DISM"),
        sys_root.join("Logs").join("MoSetup"),
    ]
}

pub fn discover_wer_and_dump_dirs(local_app_data: &Path, prog_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    // LocalAppData WER & CrashDumps
    if !local_app_data.as_os_str().is_empty() {
        let local_wer = local_app_data.join("Microsoft").join("Windows").join("WER");
        dirs.push(local_wer.join("ReportArchive"));
        dirs.push(local_wer.join("ReportQueue"));
        dirs.push(local_wer.join("Temp"));
        dirs.push(local_wer.join("ERC"));
        dirs.push(local_app_data.join("CrashDumps"));
    }

    // ProgramData WER
    if !prog_data.as_os_str().is_empty() {
        let pd_wer = prog_data.join("Microsoft").join("Windows").join("WER");
        dirs.push(pd_wer.join("ReportArchive"));
        dirs.push(pd_wer.join("ReportQueue"));
        dirs.push(pd_wer.join("Temp"));
        dirs.push(pd_wer.join("ERC"));
    }

    dirs
}

pub fn discover_shader_and_cert_dirs(local_app_data: &Path, user_profile: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !local_app_data.as_os_str().is_empty() {
        dirs.push(local_app_data.join("D3DSCache"));
        dirs.push(
            local_app_data
                .join("Microsoft")
                .join("DirectX")
                .join("ShaderCache"),
        );
    }
    if !user_profile.as_os_str().is_empty() {
        dirs.push(
            user_profile
                .join("AppData")
                .join("LocalLow")
                .join("Microsoft")
                .join("CryptnetUrlCache")
                .join("Content"),
        );
        dirs.push(
            user_profile
                .join("AppData")
                .join("LocalLow")
                .join("Microsoft")
                .join("CryptnetUrlCache")
                .join("MetaData"),
        );
    }
    dirs
}

pub fn discover_system_temp_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root
            .join("System32")
            .join("config")
            .join("systemprofile")
            .join("AppData")
            .join("Local")
            .join("Temp"),
        sys_root.join("SystemTemp"),
    ]
}

/// This account's folder in the `$Recycle.Bin` of every local fixed drive.
///
/// `Clear-RecycleBin` empties the bin of the account that runs it, and the
/// sweep after it has to stay inside the same folders. It walked every
/// account's folder on every drive letter, so it emptied the other accounts'
/// bins as well. Nothing here touches a drive: the list is built from the
/// drive types when the module is built, on the UI thread, where probing a
/// disconnected network drive could hang the window.
pub fn discover_recycle_bin_dirs() -> Vec<PathBuf> {
    let Some(sid) = crate::utils::admin::current_user_sid() else {
        return Vec::new();
    };
    fixed_drives()
        .into_iter()
        .map(|letter| PathBuf::from(format!("{letter}:\\$Recycle.Bin")).join(&sid))
        .collect()
}

/// The letters of the local fixed drives, as the drive table knows them.
fn fixed_drives() -> Vec<char> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| (b'A' + i) as char)
        .filter(|letter| {
            let root: Vec<u16> = format!("{letter}:\\")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
        })
        .collect()
}

/// The filesystem roots this module measures and deletes under.
///
/// This is the module's filesystem seam. Every path used by `scan` and `fix`
/// derives from one of these fields, so a test can point the whole module at a
/// temporary directory — without it, calling `fix("sys_clean_browser_cache")`
/// in a test permanently deletes the *test machine's* real browser caches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanerPaths {
    pub sys_root: PathBuf,
    pub prog_data: PathBuf,
    pub local_app_data: PathBuf,
    pub app_data: PathBuf,
    pub user_profile: PathBuf,
    pub recycle_bins: Vec<PathBuf>,
    /// The folder WinMedic remembers the last component store cleanup in;
    /// `None` remembers nothing. See [`WINSXS_PACKAGES_LEFT_FILE`].
    pub data_dir: Option<PathBuf>,
    /// How long a file in the system temp folders is left alone after it
    /// was written: [`TEMP_FILE_MIN_AGE`] on the real machine, no time
    /// under [`Self::rooted_at`], whose files a test has just written.
    pub temp_min_age: Duration,
    /// Whether the short-term WinSxS analysis cache may probe the live
    /// Windows CBS registry. Enabled only by [`Self::from_env_remembering`].
    pub winsxs_cache: WinSxSCachePolicy,
}

impl CleanerPaths {
    /// Build a [`CleanerPaths`] from explicit roots with production defaults
    /// (`data_dir: None`, `temp_min_age: TEMP_FILE_MIN_AGE`).
    pub(crate) fn from_roots(
        sys_root: PathBuf,
        prog_data: PathBuf,
        local_app_data: PathBuf,
        app_data: PathBuf,
        user_profile: PathBuf,
        recycle_bins: Vec<PathBuf>,
    ) -> Self {
        Self {
            sys_root,
            prog_data,
            local_app_data,
            app_data,
            user_profile,
            recycle_bins,
            data_dir: None,
            temp_min_age: TEMP_FILE_MIN_AGE,
            winsxs_cache: WinSxSCachePolicy::Disabled,
        }
    }

    /// The real Windows locations, resolved via Windows Known Folder APIs.
    ///
    /// Remembers nothing: modules built around a test's command runner use
    /// inert paths by default, and DISM's canned answers must never reach the
    /// machine's own data folder. See [`Self::from_env_remembering`].
    pub fn from_env() -> Self {
        Self::from_roots(
            get_system_root(),
            get_program_data(),
            get_local_app_data(),
            get_app_data(),
            get_user_profile(),
            discover_recycle_bin_dirs(),
        )
    }

    /// [`Self::from_env`], remembering in `%ProgramData%\WinMedic`, where the
    /// settings and logs are. Only for a module that runs the machine's own
    /// DISM.
    pub fn from_env_remembering() -> Self {
        Self {
            data_dir: Some(known_folders::app_data_dir()),
            winsxs_cache: WinSxSCachePolicy::LiveRegistry,
            ..Self::from_env()
        }
    }

    /// Only the folders of the PC: WinMedic runs as another account than the
    /// one signed in, whose profile and Recycle Bin are not those of the
    /// person at the PC.
    pub(crate) fn without_the_account(self) -> Self {
        Self {
            local_app_data: PathBuf::new(),
            app_data: PathBuf::new(),
            user_profile: PathBuf::new(),
            recycle_bins: Vec::new(),
            ..self
        }
    }

    /// Empty/no-op roots that never scan, read, or delete anything on the host
    /// machine. Default for test seams such as `get_all_modules_with_runner`
    /// and `SystemCleanerModule::with_runner`.
    pub fn inert() -> Self {
        Self {
            sys_root: PathBuf::new(),
            prog_data: PathBuf::new(),
            local_app_data: PathBuf::new(),
            app_data: PathBuf::new(),
            user_profile: PathBuf::new(),
            recycle_bins: Vec::new(),
            data_dir: None,
            temp_min_age: TEMP_FILE_MIN_AGE,
            winsxs_cache: WinSxSCachePolicy::Disabled,
        }
    }

    /// Every root relocated under `base`, mirroring the real layout.
    ///
    /// Intended for tests and for anything else that must not touch the live
    /// system.
    pub fn rooted_at(base: &Path) -> Self {
        Self {
            sys_root: base.join("Windows"),
            prog_data: base.join("ProgramData"),
            local_app_data: base.join("AppData").join("Local"),
            app_data: base.join("AppData").join("Roaming"),
            user_profile: base.join("UserProfile"),
            recycle_bins: vec![base.join("$Recycle.Bin")],
            data_dir: Some(base.join("ProgramData").join("WinMedic")),
            temp_min_age: Duration::ZERO,
            winsxs_cache: WinSxSCachePolicy::Disabled,
        }
    }

    /// How many reclaimable packages the last cleanup left, if remembered.
    ///
    /// A missing, symlinked, or damaged note is no note: the finding is raised
    /// as it was before anything was remembered.
    pub(super) fn packages_left_by_last_cleanup(&self) -> Option<u32> {
        let file = self.data_dir.as_ref()?.join(WINSXS_PACKAGES_LEFT_FILE);
        let text = read_to_string_bounded_no_follow(&file, MAX_WINSXS_NOTE_BYTES).ok()?;
        text.trim().parse().ok()
    }

    /// How long the last finished analysis took, if remembered.
    pub(super) fn last_analysis_duration(&self) -> Option<Duration> {
        let file = self.data_dir.as_ref()?.join(WINSXS_ANALYSIS_SECONDS_FILE);
        let text = read_to_string_bounded_no_follow(&file, MAX_WINSXS_NOTE_BYTES).ok()?;
        let seconds: u64 = text.trim().parse().ok()?;
        Some(Duration::from_secs(seconds))
    }

    /// Remember how long an analysis took. Best effort: without the note the
    /// next scan's bar runs by `ANALYSIS_EXPECTED_DEFAULT`. Refuses to follow
    /// symlinks or directory junctions.
    pub(super) fn remember_analysis_duration(&self, took: Duration) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        if !reached_without_link(dir) {
            return;
        }
        let _ = write_atomic_no_follow(
            &dir.join(WINSXS_ANALYSIS_SECONDS_FILE),
            took.as_secs().to_string().as_bytes(),
        );
    }

    /// Remember how many packages a cleanup left, or forget with `None`.
    ///
    /// Best effort: a note that cannot be written only means the finding comes
    /// back on the next scan. Refuses to follow symlinks or directory junctions.
    pub(super) fn remember_packages_left(&self, left: Option<u32>) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        let file = dir.join(WINSXS_PACKAGES_LEFT_FILE);
        match left {
            Some(left) => {
                if !reached_without_link(dir) {
                    return;
                }
                let _ = write_atomic_no_follow(&file, left.to_string().as_bytes());
            }
            None => {
                super::safe_fs::delete_named_regular_file(dir, WINSXS_PACKAGES_LEFT_FILE);
            }
        }
    }

    /// Read the short-term WinSxS analysis cache from `data_dir`, returning
    /// `None` if absent, symlinked, unreadable, or malformed.
    pub(super) fn load_winsxs_analysis_cache(&self) -> Option<CachedWinSxSAnalysis> {
        let file = self.data_dir.as_ref()?.join(WINSXS_ANALYSIS_CACHE_FILE);
        let text = read_to_string_bounded_no_follow(&file, MAX_WINSXS_NOTE_BYTES).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Persist a validated WinSxS analysis snapshot atomically. Best effort:
    /// on failure the next scan simply runs DISM again.
    pub(super) fn save_winsxs_analysis_cache(&self, entry: &CachedWinSxSAnalysis) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec_pretty(entry) else {
            return;
        };
        let _ = write_atomic_no_follow(&dir.join(WINSXS_ANALYSIS_CACHE_FILE), &bytes);
    }

    /// Drop any cached WinSxS analysis (e.g. after `StartComponentCleanup` or
    /// when a pending reboot is detected).
    pub(super) fn clear_winsxs_analysis_cache(&self) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        super::safe_fs::delete_named_regular_file(dir, WINSXS_ANALYSIS_CACHE_FILE);
    }
}

impl Default for CleanerPaths {
    fn default() -> Self {
        Self::inert()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[test]
    fn remember_helpers_refuse_to_write_or_delete_through_junction() {
        let base = crate::utils::test_tmp::TempDir::new("cleaner_paths_junction");
        let target = base.path().join("protected_target");
        std::fs::create_dir_all(&target).unwrap();
        let existing_pkg = target.join(WINSXS_PACKAGES_LEFT_FILE);
        std::fs::write(&existing_pkg, "keep-me").unwrap();

        let junction = base.path().join("WinMedic");
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed");

        let paths = CleanerPaths {
            data_dir: Some(junction.clone()),
            ..CleanerPaths::inert()
        };
        paths.remember_analysis_duration(Duration::from_secs(42));
        assert!(
            !target.join(WINSXS_ANALYSIS_SECONDS_FILE).exists(),
            "remember_analysis_duration must not write through a junction"
        );
        assert_eq!(paths.last_analysis_duration(), None);

        paths.remember_packages_left(Some(7));
        assert_eq!(
            std::fs::read_to_string(&existing_pkg).unwrap(),
            "keep-me",
            "remember_packages_left(Some) must not overwrite through a junction"
        );
        paths.remember_packages_left(None);
        assert!(
            existing_pkg.exists(),
            "remember_packages_left(None) must not delete through a junction"
        );
        assert_eq!(paths.packages_left_by_last_cleanup(), None);

        let _ = std::fs::remove_dir(&junction);
    }

    #[test]
    fn from_env_remembering_uses_program_data_winmedic() {
        let paths = CleanerPaths::from_env_remembering();
        assert_eq!(paths.data_dir, Some(known_folders::app_data_dir()));

        let base = Path::new(r"C:\sandbox");
        let rooted = CleanerPaths::rooted_at(base);
        assert_eq!(
            rooted.data_dir,
            Some(base.join("ProgramData").join("WinMedic"))
        );
    }
}
