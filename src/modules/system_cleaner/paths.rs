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

const MAX_WINSXS_NOTE_BYTES: u64 = 64 * 1024;
const CHROMIUM_CACHE_DIRS: &[&str] = &["Cache", "Code Cache", "GPUCache"];

/// Controls whether cached WinSxS analysis may query the live CBS registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WinSxSCachePolicy {
    #[default]
    Disabled,
    LiveRegistry,
}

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

fn push_subdirs(
    root: &Path,
    subdirs: &[&str],
    filter: impl Fn(&str) -> bool,
    dirs: &mut Vec<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let profile = entry.path();
        if !profile.is_dir() || !filter(&entry.file_name().to_string_lossy()) {
            continue;
        }
        for sub in subdirs {
            dirs.push(profile.join(sub));
        }
    }
}

pub fn discover_delivery_optimization_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root.join("SoftwareDistribution").join("DeliveryOptimization"),
        sys_root.join(r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
    ]
}

pub fn discover_browser_cache_dirs(local_app_data: &Path, app_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !local_app_data.as_os_str().is_empty() {
        for rel in [
            r"Google\Chrome\User Data",
            r"Microsoft\Edge\User Data",
            r"BraveSoftware\Brave-Browser\User Data",
        ] {
            push_subdirs(
                &local_app_data.join(rel),
                CHROMIUM_CACHE_DIRS,
                |name| name == "Default" || name.starts_with("Profile "),
                &mut dirs,
            );
        }
    }
    for base in [local_app_data, app_data]
        .into_iter()
        .filter(|b| !b.as_os_str().is_empty())
    {
        // Opera flavours each act as their own profile; both roots cover upgraded installs.
        push_subdirs(
            &base.join("Opera Software"),
            CHROMIUM_CACHE_DIRS,
            |_| true,
            &mut dirs,
        );
        push_subdirs(
            &base.join(r"Mozilla\Firefox\Profiles"),
            &["cache2"],
            |_| true,
            &mut dirs,
        );
    }
    dirs
}

pub fn discover_setup_log_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    ["Panther", r"Logs\CBS", r"Logs\DISM", r"Logs\MoSetup"]
        .into_iter()
        .map(|rel| sys_root.join(rel))
        .collect()
}

pub fn discover_wer_and_dump_dirs(local_app_data: &Path, prog_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for base in [local_app_data, prog_data]
        .into_iter()
        .filter(|b| !b.as_os_str().is_empty())
    {
        let wer = base.join(r"Microsoft\Windows\WER");
        for sub in ["ReportArchive", "ReportQueue", "Temp", "ERC"] {
            dirs.push(wer.join(sub));
        }
    }
    if !local_app_data.as_os_str().is_empty() {
        dirs.push(local_app_data.join("CrashDumps"));
    }
    dirs
}

pub fn discover_shader_and_cert_dirs(local_app_data: &Path, user_profile: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !local_app_data.as_os_str().is_empty() {
        dirs.push(local_app_data.join("D3DSCache"));
        dirs.push(local_app_data.join(r"Microsoft\DirectX\ShaderCache"));
    }
    if !user_profile.as_os_str().is_empty() {
        let crypt = user_profile.join(r"AppData\LocalLow\Microsoft\CryptnetUrlCache");
        dirs.push(crypt.join("Content"));
        dirs.push(crypt.join("MetaData"));
    }
    dirs
}

pub fn discover_system_temp_dirs(sys_root: &Path) -> Vec<PathBuf> {
    if sys_root.as_os_str().is_empty() {
        return Vec::new();
    }
    vec![
        sys_root.join(r"System32\config\systemprofile\AppData\Local\Temp"),
        sys_root.join("SystemTemp"),
    ]
}

/// Current account's `$Recycle.Bin` folder on each local fixed drive only.
pub fn discover_recycle_bin_dirs() -> Vec<PathBuf> {
    let Some(sid) = crate::utils::admin::current_user_sid() else {
        return Vec::new();
    };
    fixed_drives()
        .into_iter()
        .map(|letter| PathBuf::from(format!("{letter}:\\$Recycle.Bin")).join(&sid))
        .collect()
}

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

/// Filesystem seam: every path read or deleted by `system_cleaner` derives here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanerPaths {
    pub sys_root: PathBuf,
    pub prog_data: PathBuf,
    pub local_app_data: PathBuf,
    pub app_data: PathBuf,
    pub user_profile: PathBuf,
    pub recycle_bins: Vec<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub temp_min_age: Duration,
    pub winsxs_cache: WinSxSCachePolicy,
}

impl CleanerPaths {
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

    /// Real paths plus `%ProgramData%\WinMedic` persistence and live CBS cache probing.
    pub fn from_env_remembering() -> Self {
        Self {
            data_dir: Some(known_folders::app_data_dir()),
            winsxs_cache: WinSxSCachePolicy::LiveRegistry,
            ..Self::from_env()
        }
    }

    /// Machine-scoped paths only when WinMedic runs as a different account.
    pub(crate) fn without_the_account(self) -> Self {
        Self {
            local_app_data: PathBuf::new(),
            app_data: PathBuf::new(),
            user_profile: PathBuf::new(),
            recycle_bins: Vec::new(),
            ..self
        }
    }

    /// No-op roots for tests so scans/fixes never touch the host filesystem.
    pub fn inert() -> Self {
        Self::from_roots(
            PathBuf::new(),
            PathBuf::new(),
            PathBuf::new(),
            PathBuf::new(),
            PathBuf::new(),
            Vec::new(),
        )
    }

    /// Mirror the real Windows layout under `base` for isolated tests.
    pub fn rooted_at(base: &Path) -> Self {
        Self {
            sys_root: base.join("Windows"),
            prog_data: base.join("ProgramData"),
            local_app_data: base.join(r"AppData\Local"),
            app_data: base.join(r"AppData\Roaming"),
            user_profile: base.join("UserProfile"),
            recycle_bins: vec![base.join("$Recycle.Bin")],
            data_dir: Some(base.join(r"ProgramData\WinMedic")),
            temp_min_age: Duration::ZERO,
            winsxs_cache: WinSxSCachePolicy::Disabled,
        }
    }

    fn read_note(&self, file_name: &str) -> Option<String> {
        let file = self.data_dir.as_ref()?.join(file_name);
        read_to_string_bounded_no_follow(&file, MAX_WINSXS_NOTE_BYTES).ok()
    }

    fn write_note(&self, file_name: &str, bytes: &[u8]) {
        if let Some(dir) = &self.data_dir
            && reached_without_link(dir)
        {
            let _ = write_atomic_no_follow(&dir.join(file_name), bytes);
        }
    }

    pub(super) fn packages_left_by_last_cleanup(&self) -> Option<u32> {
        self.read_note(WINSXS_PACKAGES_LEFT_FILE)?
            .trim()
            .parse()
            .ok()
    }

    pub(super) fn last_analysis_duration(&self) -> Option<Duration> {
        Some(Duration::from_secs(
            self.read_note(WINSXS_ANALYSIS_SECONDS_FILE)?
                .trim()
                .parse()
                .ok()?,
        ))
    }

    pub(super) fn remember_analysis_duration(&self, took: Duration) {
        self.write_note(
            WINSXS_ANALYSIS_SECONDS_FILE,
            took.as_secs().to_string().as_bytes(),
        );
    }

    pub(super) fn remember_packages_left(&self, left: Option<u32>) {
        match left {
            Some(n) => self.write_note(WINSXS_PACKAGES_LEFT_FILE, n.to_string().as_bytes()),
            None => {
                if let Some(dir) = &self.data_dir {
                    super::safe_fs::delete_named_regular_file(dir, WINSXS_PACKAGES_LEFT_FILE);
                }
            }
        }
    }

    pub(super) fn load_winsxs_analysis_cache(&self) -> Option<CachedWinSxSAnalysis> {
        serde_json::from_str(&self.read_note(WINSXS_ANALYSIS_CACHE_FILE)?).ok()
    }

    pub(super) fn save_winsxs_analysis_cache(&self, entry: &CachedWinSxSAnalysis) {
        if let Ok(bytes) = serde_json::to_vec_pretty(entry) {
            self.write_note(WINSXS_ANALYSIS_CACHE_FILE, &bytes);
        }
    }

    pub(super) fn clear_winsxs_analysis_cache(&self) {
        if let Some(dir) = &self.data_dir {
            super::safe_fs::delete_named_regular_file(dir, WINSXS_ANALYSIS_CACHE_FILE);
        }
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
