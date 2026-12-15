//! Windows installation media as the repair source for DISM.
//!
//! `DISM /RestoreHealth` takes the files it puts back from Windows Update.
//! When Windows Update cannot deliver them - broken, blocked, a WSUS server
//! without repair content, no internet - DISM stops with one of
//! [`SOURCE_MISSING`]. The `install.wim` of a Windows ISO holds the files of
//! the build it was made from, and DISM repairs from it when it is named as
//! the source.
//!
//! Only files of the exact version the ISO carries can come from it. A PC with
//! newer updates than the ISO, or damage in component versions later updates
//! replaced, needs Windows Update or a repair install: on the development PC
//! the damage was in 10.0.26100.1591 components, replaced by .9278 ones, and
//! the current 25H2 ISO (26200.8037) held neither.
//!
//! The ISO is looked for where a user puts one: the Downloads folder, or
//! already mounted, or on an inserted USB stick or DVD. Which image in it fits
//! is decided by the edition id and the build, which read the same in every
//! display language.

use crate::utils::cmd::{CmdOutput, ps_single_quoted};
use std::path::{Path, PathBuf};

/// The HRESULTs DISM exits with when it found nowhere to take the files from:
/// the source files could not be found, could not be downloaded, a group
/// policy keeps DISM from downloading them, or the repair content was found
/// nowhere (`CBS_E_REPAIR_CONTENT_MISSING`, "Check the internet connectivity
/// or use the Source option").
///
/// DISM exits with the HRESULT it prints as `Error: 0x800f0915`, and with a
/// plain Windows error number as it prints `Error: 11`.
pub const SOURCE_MISSING: [u32; 4] = [0x800F_081F, 0x800F_0906, 0x800F_0907, 0x800F_0915];

/// Whether a DISM run stopped because it had no source for the files.
pub fn source_missing(out: &CmdOutput) -> bool {
    out.exit_code
        .is_some_and(|code| SOURCE_MISSING.contains(&(code as u32)))
}

/// How many ISOs from the Downloads folder are mounted at most, the newest
/// first. Not every ISO there is a Windows one.
const MAX_ISOS: usize = 3;

/// Whether `folder` is a local drive-letter directory path (`<Drive>:\...`)
/// with no control characters, UNC prefix, device prefix, or parent traversal.
fn is_local_drive_dir(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    if s.chars().any(char::is_control) {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    !path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// Whether `path`'s drive root (`<Drive>:\`) resides on a local volume (fixed,
/// removable, or RAM disk) rather than a network-mapped (`DRIVE_REMOTE`) share.
#[cfg(windows)]
fn is_local_volume_root(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_RAMDISK: u32 = 6;

    let Some(s) = path.to_str() else {
        return false;
    };
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let root = format!("{}:\\", bytes[0] as char);
    let wide: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
    matches!(drive_type, DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_RAMDISK)
}

#[cfg(not(windows))]
fn is_local_volume_root(path: &Path) -> bool {
    is_local_drive_dir(path)
}

/// Verified local `.iso` paths in a `Downloads` folder together with pinned
/// directory and file handles held open without `FILE_SHARE_DELETE`.
///
/// Holding these handles across elevated `Get-DiskImage`, `Mount-DiskImage`,
/// and `Dismount-DiskImage` prevents an unprivileged user from renaming or
/// deleting `Downloads`, any ancestor directory, or any candidate `.iso` file
/// to swap in an NTFS junction or symlink pointing at a remote `\??\UNC\...`
/// share (TOCTOU swap).
#[derive(Debug, Default)]
pub struct PinnedIsos {
    paths: Vec<PathBuf>,
    _handles: Vec<std::fs::File>,
}

impl PinnedIsos {
    /// Final local-volume `.iso` paths verified through the pinned handles,
    /// ordered newest first.
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

/// Open `folder` without following reparse points and without
/// `FILE_SHARE_DELETE`, verifying that neither `folder` nor any ancestor is a
/// symlink/junction and that its kernel-resolved final path resides on a local
/// drive volume.
fn pin_local_downloads_dir(folder: &Path) -> Option<(std::fs::File, PathBuf)> {
    if !is_local_drive_dir(folder) {
        return None;
    }
    if !crate::utils::fs_stats::reached_without_link(folder) {
        return None;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(folder)
            .ok()?;
        let meta = handle.metadata().ok()?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return None;
        }
        let final_dir = crate::utils::acl::final_path_of_file(&handle).ok()?;
        if !is_local_drive_dir(&final_dir)
            || !is_local_volume_root(&final_dir)
            || !crate::utils::acl::same_final_path(folder, &final_dir)
        {
            return None;
        }
        Some((handle, final_dir))
    }
    #[cfg(not(windows))]
    {
        let meta = folder.symlink_metadata().ok()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return None;
        }
        let canon = std::fs::canonicalize(folder).ok()?;
        let canon_str = canon.to_string_lossy();
        let plain_canon = PathBuf::from(canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str));
        if !is_local_drive_dir(&plain_canon) {
            return None;
        }
        let handle = std::fs::File::open(&plain_canon).ok()?;
        Some((handle, plain_canon))
    }
}

/// Open a direct `.iso` child inside the already-pinned `final_dir` without
/// following reparse points and without `FILE_SHARE_DELETE`, resolving and
/// validating its final local-volume path through the open handle.
fn pin_local_iso_file(
    final_dir: &Path,
    entry_name: &std::ffi::OsStr,
) -> Option<(std::time::SystemTime, PathBuf, std::fs::File)> {
    let mut comps = Path::new(entry_name).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    ) {
        return None;
    }

    let candidate = final_dir.join(entry_name);
    if !candidate.to_str().is_some_and(is_valid_iso_path) {
        return None;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };

        let handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&candidate)
            .ok()?;
        let meta = handle.metadata().ok()?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return None;
        }
        let final_iso = crate::utils::acl::final_path_of_file(&handle).ok()?;
        if !final_iso.to_str().is_some_and(is_valid_iso_path)
            || !is_local_volume_root(&final_iso)
            || !crate::utils::acl::same_final_path(&candidate, &final_iso)
            || !final_iso
                .parent()
                .is_some_and(|parent| crate::utils::acl::same_final_path(final_dir, parent))
        {
            return None;
        }
        Some((meta.modified().ok()?, final_iso, handle))
    }
    #[cfg(not(windows))]
    {
        let meta = candidate.symlink_metadata().ok()?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return None;
        }
        let handle = std::fs::File::open(&candidate).ok()?;
        Some((meta.modified().ok()?, candidate, handle))
    }
}

/// Discover and pin the newest local `.iso` files directly in `folder`.
///
/// Rejects UNC / Folder-Redirection shares, mapped network drives,
/// symlinks/junctions/reparse points on `folder`, any ancestor, or any `.iso`
/// file, and holds non-`FILE_SHARE_DELETE` handles on both `folder` and every
/// returned `.iso` until [`PinnedIsos`] is dropped.
pub fn pin_isos_in(folder: &Path) -> PinnedIsos {
    let Some((dir_handle, final_dir)) = pin_local_downloads_dir(folder) else {
        return PinnedIsos::default();
    };
    let Ok(entries) = std::fs::read_dir(&final_dir) else {
        return PinnedIsos::default();
    };
    let mut isos: Vec<(std::time::SystemTime, PathBuf, std::fs::File)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| pin_local_iso_file(&final_dir, &entry.file_name()))
        .collect();
    isos.sort_by_key(|(modified, _, _)| std::cmp::Reverse(*modified));
    isos.truncate(MAX_ISOS);
    if isos.is_empty() {
        return PinnedIsos::default();
    }

    let mut handles = Vec::with_capacity(1 + isos.len());
    handles.push(dir_handle);
    let mut paths = Vec::with_capacity(isos.len());
    for (_, path, handle) in isos {
        paths.push(path);
        handles.push(handle);
    }
    PinnedIsos {
        paths,
        _handles: handles,
    }
}

/// The local `.iso` files directly in `folder`, the newest first.
///
/// Rejects UNC / Folder-Redirection shares, symlinks/reparse points, and
/// parent-traversal paths before touching the filesystem so elevated repairs
/// never trigger outbound SMB/NTLM requests or mount remote ISOs.
///
/// Callers invoking elevated `Get-DiskImage` / `Mount-DiskImage` should prefer
/// [`pin_isos_in`] and hold the returned [`PinnedIsos`] guard across those
/// operations to prevent TOCTOU junction/symlink swaps.
pub fn isos_in(folder: &Path) -> Vec<PathBuf> {
    pin_isos_in(folder).paths
}

fn ps_list(isos: &[String]) -> String {
    let quoted: Vec<String> = isos.iter().map(|iso| ps_single_quoted(iso)).collect();
    format!("@({})", quoted.join(", "))
}

/// Mounts each of `isos` that is not mounted yet and lists every Windows
/// image on every drive, one tab-separated line each:
///
/// - `WINDOWS  <edition id>  <build>  <display version>` of this PC,
/// - `MOUNTED  <iso>` for each ISO this script mounted,
/// - `ISO  <drive letter>  <iso>` for each ISO that is mounted now,
/// - `IMAGE  <index>  <edition id>  <version>  <languages>  <file>`,
/// - `FAILED  <iso or file>  <message>`.
///
/// WIM XML fields (`EditionId`, `Version`, `Languages`) have control
/// characters (`\r`, `\n`, `\t`, etc.) stripped before emitting so a crafted
/// ISO cannot inject synthetic lines into stdout.
///
/// `Get-WindowsImage` needs elevation, as every repair does.
pub fn find_script(isos: &[PathBuf]) -> String {
    let isos: Vec<String> = isos
        .iter()
        .filter_map(|p| {
            p.to_str()
                .filter(|s| is_valid_iso_path(s))
                .map(str::to_string)
        })
        .collect();
    format!(
        r#"$clean = {{ param($v) (([string]$v) -replace '[\r\n\t\x00-\x1F]', ' ').Trim() }}
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"WINDOWS`t$(& $clean $os.EditionID)`t$(& $clean $os.CurrentBuild)`t$(& $clean $os.DisplayVersion)"
foreach ($iso in {isos}) {{
    try {{
        $image = Get-DiskImage -ImagePath $iso -ErrorAction Stop
        if (-not $image.Attached) {{
            $image = Mount-DiskImage -ImagePath $iso -StorageType ISO -PassThru -ErrorAction Stop
            "MOUNTED`t$iso"
        }}
        "ISO`t$(($image | Get-Volume).DriveLetter)`t$iso"
    }} catch {{ "FAILED`t$iso`t$(& $clean $_.Exception.Message)" }}
}}
foreach ($volume in Get-Volume) {{
    if (-not $volume.DriveLetter) {{ continue }}
    foreach ($name in 'install.wim', 'install.esd') {{
        $file = "$($volume.DriveLetter):\sources\$name"
        if (-not (Test-Path -LiteralPath $file)) {{ continue }}
        try {{
            foreach ($entry in Get-WindowsImage -ImagePath $file -ErrorAction Stop) {{
                $image = Get-WindowsImage -ImagePath $file -Index $entry.ImageIndex -ErrorAction Stop
                "IMAGE`t$($image.ImageIndex)`t$(& $clean $image.EditionId)`t$(& $clean $image.Version)`t$(& $clean ($image.Languages -join ','))`t$file"
            }}
        }} catch {{ "FAILED`t$file`t$(& $clean $_.Exception.Message)" }}
    }}
}}"#,
        isos = ps_list(&isos)
    )
}

/// Prints `ATTACHED  <iso>` for each of `isos` that is mounted already, so
/// the ones a search mounts can be told apart even when it never reports.
pub fn attached_script(isos: &[PathBuf]) -> String {
    let isos: Vec<String> = isos
        .iter()
        .filter_map(|p| {
            p.to_str()
                .filter(|s| is_valid_iso_path(s))
                .map(str::to_string)
        })
        .collect();
    format!(
        "foreach ($iso in {}) {{ if ((Get-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue).Attached) {{ \"ATTACHED`t$iso\" }} }}",
        ps_list(&isos)
    )
}

/// The ISOs [`attached_script`] found mounted.
pub fn attached(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix("ATTACHED\t"))
        .map(str::to_string)
        .collect()
}

/// Unmounts the ISOs [`find_script`] mounted.
pub fn dismount_script(isos: &[String]) -> String {
    format!(
        "foreach ($iso in {}) {{ Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null }}",
        ps_list(isos)
    )
}

/// Windows 11 starts at build 22000; the builds below are Windows 10.
fn is_windows_11(build: u32) -> bool {
    build >= 22000
}

/// Whether `file` is strictly `<DriveLetter>:\sources\install.wim` or
/// `<DriveLetter>:\sources\install.esd` with no control characters, traversal,
/// or UNC prefix. Prevents crafted WIM metadata from pointing elevated
/// `dism.exe /Source:` at an arbitrary or remote path.
pub fn is_valid_image_file(file: &str) -> bool {
    if file.chars().any(char::is_control) {
        return false;
    }
    let bytes = file.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let rest = &file[3..];
    rest.eq_ignore_ascii_case(r"sources\install.wim")
        || rest.eq_ignore_ascii_case(r"sources\install.esd")
}

/// Whether `path` looks like a local `.iso` path (drive-letter anchored, no
/// control characters, no parent traversal).
pub(crate) fn is_valid_iso_path(path: &str) -> bool {
    if path.chars().any(char::is_control) {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.len() < 8 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    if !path.to_ascii_lowercase().ends_with(".iso") {
        return false;
    }
    !Path::new(path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// The Windows this PC runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThisWindows {
    pub edition: String,
    pub build: u32,
    pub display_version: String,
}

impl ThisWindows {
    /// Windows 11 starts at build 22000; ProductName says "Windows 10" on it
    /// still.
    fn is_windows_11(&self) -> bool {
        self.build >= 22000
    }

    /// "the current Windows 11 ISO", for telling the user which ISO to get.
    pub fn iso_to_get(&self) -> String {
        let name = if self.is_windows_11() {
            "Windows 11"
        } else {
            "Windows 10"
        };
        format!("the current {name} ISO")
    }

    /// The page on microsoft.com/software-download/ that offers its ISO.
    pub fn download_page(&self) -> &'static str {
        if self.is_windows_11() {
            "windows11"
        } else {
            "windows10"
        }
    }
}

/// One Windows image on installation media.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaImage {
    pub index: u32,
    pub edition: String,
    pub version: String,
    pub languages: String,
    /// `D:\sources\install.wim`
    pub file: String,
}

impl MediaImage {
    fn build(&self) -> Option<u32> {
        self.version.split('.').nth(2)?.parse().ok()
    }

    fn version_key(&self) -> Vec<u32> {
        self.version
            .split('.')
            .filter_map(|part| part.parse().ok())
            .collect()
    }

    /// DISM's `/Source` for this image, `/Source:wim:D:\sources\install.wim:6`.
    pub fn dism_source(&self) -> String {
        let kind = if self.file.to_ascii_lowercase().ends_with(".esd") {
            "esd"
        } else {
            "wim"
        };
        format!("/Source:{kind}:{}:{}", self.file, self.index)
    }
}

/// What [`find_script`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Media {
    pub windows: Option<ThisWindows>,
    pub images: Vec<MediaImage>,
    /// The ISOs the script mounted, to unmount again.
    pub mounted: Vec<String>,
    /// Drive letter and ISO of every mounted ISO.
    pub isos: Vec<(char, String)>,
    /// What could not be mounted or read, for the log.
    pub failed: Vec<String>,
}

impl Media {
    pub fn parse(stdout: &str) -> Self {
        let mut media = Media::default();
        for line in stdout.lines() {
            // Split first, then trim what ends the line. The last field can
            // be empty, and its tab is then the end of the line: trimmed
            // before the split, the line about a Windows 10 before 20H2,
            // which has no `DisplayVersion`, had three fields for four, and
            // no ISO was ever a source there (#274).
            let mut fields: Vec<&str> = line.split('\t').collect();
            if let Some(last) = fields.last_mut() {
                *last = last.trim_end();
            }
            match fields.as_slice() {
                ["WINDOWS", edition, build, display_version] => {
                    if !has_control_chars(edition)
                        && !has_control_chars(display_version)
                        && let Ok(build) = build.parse()
                    {
                        media.windows = Some(ThisWindows {
                            edition: edition.to_string(),
                            build,
                            display_version: display_version.to_string(),
                        });
                    }
                }
                ["MOUNTED", iso] => {
                    if is_valid_iso_path(iso) {
                        media.mounted.push(iso.to_string());
                    }
                }
                ["ISO", letter, iso] => {
                    if let Some(letter) = letter.chars().next().filter(char::is_ascii_alphabetic)
                        && is_valid_iso_path(iso)
                    {
                        media.isos.push((letter, iso.to_string()));
                    }
                }
                ["IMAGE", index, edition, version, languages, file] => {
                    if is_valid_image_file(file)
                        && !has_control_chars(edition)
                        && !has_control_chars(version)
                        && !has_control_chars(languages)
                        && let Ok(index) = index.parse::<u32>()
                        && index > 0
                    {
                        media.images.push(MediaImage {
                            index,
                            edition: edition.to_string(),
                            version: version.to_string(),
                            languages: languages.to_string(),
                            file: file.to_string(),
                        });
                    }
                }
                ["FAILED", what, message] => media.failed.push(format!("{what}: {message}")),
                _ => {}
            }
        }
        media
    }

    /// Keep only `MOUNTED` entries that match one of `requested_isos` when
    /// callers know the exact set of ISOs handed to [`find_script`].
    pub fn retain_mounted_from(&mut self, requested_isos: &[PathBuf]) {
        if requested_isos.is_empty() {
            return;
        }
        let allowed: Vec<String> = requested_isos
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        self.mounted
            .retain(|m| allowed.iter().any(|a| a.eq_ignore_ascii_case(m)));
    }

    /// The image to repair from: one of this PC's edition and Windows
    /// version, from the same build if there is one, the newest otherwise.
    /// DISM decides whether its files fit.
    pub fn best(&self) -> Option<&MediaImage> {
        let windows = self.windows.as_ref()?;
        self.images
            .iter()
            .filter(|image| image.edition.eq_ignore_ascii_case(&windows.edition))
            .filter(|image| {
                image
                    .build()
                    .is_some_and(|build| is_windows_11(build) == is_windows_11(windows.build))
            })
            .max_by_key(|image| (image.build() == Some(windows.build), image.version_key()))
    }

    /// Where `image` came from, as the user knows it: the ISO's file name,
    /// or the drive of a USB stick or DVD.
    pub fn origin(&self, image: &MediaImage) -> String {
        let letter = image.file.chars().next().map(|c| c.to_ascii_uppercase());
        self.isos
            .iter()
            .find(|(drive, _)| Some(drive.to_ascii_uppercase()) == letter)
            .map(|(_, iso)| iso.rsplit('\\').next().unwrap_or(iso).to_string())
            .unwrap_or_else(|| format!("drive {}:", letter.unwrap_or('?')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::decode::decode_output;
    use crate::utils::test_tmp::TempDir;

    // What `find_script` printed, elevated, for the German 25H2 ISO from
    // microsoft.com; see tests/fixtures/README.md.
    const MOUNTED_IT: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_install_media_mount.bin");
    const MOUNTED_ALREADY: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_install_media_mounted.bin");
    const NOT_AN_ISO: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_install_media_not_an_iso.bin");
    const ISO: &str = r"C:\Users\user\Downloads\Win11_25H2_German_x64_v2.iso";

    const THIS_PC: &str = "WINDOWS\tProfessional\t26200\t25H2\r\n";

    /// An `IMAGE` line in the captured shape, for media no capture has.
    fn image_line(index: u32, edition: &str, version: &str, file: &str) -> String {
        format!("IMAGE\t{index}\t{edition}\t{version}\tde-DE\t{file}\r\n")
    }

    #[test]
    fn dism_exits_with_the_hresult_it_prints() {
        // Captured: "Error: 0x800f0915" exited -2146498283, "Error: 11" 11.
        let missing = CmdOutput::with_output(-2146498283, "", "");
        assert!(source_missing(&missing));
        let not_found = CmdOutput::with_output(0x800F_081Fu32 as i32, "", "");
        assert!(source_missing(&not_found));
        assert!(!source_missing(&CmdOutput::with_output(11, "", "")));
        assert!(!source_missing(&CmdOutput::with_output(740, "", "")));
        assert!(!source_missing(&CmdOutput::ok("")));
    }

    #[test]
    fn the_pro_image_of_the_captured_iso_is_chosen() {
        let media = Media::parse(&decode_output(MOUNTED_IT));
        assert_eq!(
            media.windows,
            Some(ThisWindows {
                edition: "Professional".to_string(),
                build: 26200,
                display_version: "25H2".to_string(),
            })
        );
        assert_eq!(media.mounted, vec![ISO.to_string()]);
        assert_eq!(media.images.len(), 10);
        // Not ProfessionalN, ProfessionalEducation or ProfessionalWorkstation.
        let best = media.best().expect("the ISO has a Pro image");
        assert_eq!(best.index, 5);
        assert_eq!(best.version, "10.0.26200.8037");
        assert_eq!(best.dism_source(), r"/Source:wim:D:\sources\install.wim:5");
        assert_eq!(media.origin(best), "Win11_25H2_German_x64_v2.iso");
    }

    #[test]
    fn an_iso_the_user_mounted_is_left_mounted() {
        let media = Media::parse(&decode_output(MOUNTED_ALREADY));
        assert!(media.mounted.is_empty());
        assert_eq!(media.isos, vec![('D', ISO.to_string())]);
        assert_eq!(media.best().map(|image| image.index), Some(5));
    }

    #[test]
    fn a_file_that_is_no_iso_does_not_stop_the_search() {
        let media = Media::parse(&decode_output(NOT_AN_ISO));
        assert_eq!(
            media.failed,
            vec![
                r"C:\Users\user\Desktop\winmedic-capture\out\not-an-iso.iso: Die Datei oder das Verzeichnis ist beschädigt und nicht lesbar."
                    .to_string()
            ]
        );
        assert!(media.mounted.is_empty());
        let best = media.best().unwrap();
        assert_eq!(media.origin(best), "drive D:");
    }

    #[test]
    fn the_image_of_this_build_comes_first() {
        let media = Media::parse(&format!(
            "{THIS_PC}{}{}",
            image_line(
                5,
                "Professional",
                "10.0.26300.100",
                r"E:\sources\install.wim"
            ),
            image_line(
                6,
                "Professional",
                "10.0.26200.6584",
                r"F:\sources\install.wim"
            ),
        ));
        assert_eq!(
            media.best().unwrap().dism_source(),
            r"/Source:wim:F:\sources\install.wim:6"
        );
    }

    #[test]
    fn without_this_build_the_newest_image_is_tried() {
        let media = Media::parse(&format!(
            "{THIS_PC}{}{}",
            image_line(
                6,
                "Professional",
                "10.0.26100.1742",
                r"E:\sources\install.wim"
            ),
            image_line(
                4,
                "Professional",
                "10.0.26100.4349",
                r"F:\sources\install.esd"
            ),
        ));
        let best = media.best().unwrap();
        assert_eq!(best.dism_source(), r"/Source:esd:F:\sources\install.esd:4");
        assert_eq!(media.origin(best), "drive F:");
    }

    #[test]
    fn a_windows_10_image_is_no_source_for_windows_11() {
        let media = Media::parse(&format!(
            "{THIS_PC}{}",
            image_line(
                6,
                "Professional",
                "10.0.19041.5129",
                r"E:\sources\install.wim"
            )
        ));
        assert_eq!(media.best(), None);
    }

    #[test]
    fn media_without_this_edition_is_no_source() {
        let enterprise =
            decode_output(MOUNTED_IT).replace("WINDOWS\tProfessional", "WINDOWS\tEnterprise");
        let media = Media::parse(&enterprise);
        assert_eq!(media.best(), None);
        assert_eq!(media.images.len(), 10);
    }

    /// M12: Crafted WIM metadata or injected IMAGE/MOUNTED lines with UNC
    /// paths, arbitrary paths, traversal, or control characters are rejected.
    #[test]
    fn parse_rejects_injected_paths_and_control_characters() {
        let hostile = format!(
            "{THIS_PC}\
             MOUNTED\t\\\\attacker\\share\\evil.iso\r\n\
             MOUNTED\tC:\\Users\\user\\..\\Windows\\evil.iso\r\n\
             MOUNTED\tC:\\Users\\user\\Downloads\\good.iso\r\n\
             IMAGE\t1\tProfessional\t10.0.26200.8037\ten-US\t\\\\attacker\\share\\install.wim\r\n\
             IMAGE\t2\tProfessional\t10.0.26200.8037\ten-US\tC:\\Users\\evil\\install.wim\r\n\
             IMAGE\t3\tProfessional\t10.0.26200.8037\ten-US\tD:\\sources\\..\\install.wim\r\n\
             IMAGE\t4\tProfessional\x07\t10.0.26200.8037\ten-US\tD:\\sources\\install.wim\r\n\
             IMAGE\t0\tProfessional\t10.0.26200.8037\ten-US\tD:\\sources\\install.wim\r\n\
             IMAGE\t5\tProfessional\t10.0.26200.8037\ten-US\tD:\\sources\\install.wim\r\n"
        );
        let mut media = Media::parse(&hostile);
        assert_eq!(media.images.len(), 1, "{:?}", media.images);
        assert_eq!(media.images[0].index, 5);
        assert_eq!(media.mounted, vec![r"C:\Users\user\Downloads\good.iso"]);

        media.retain_mounted_from(&[PathBuf::from(r"C:\Users\user\Downloads\other.iso")]);
        assert!(media.mounted.is_empty());
    }

    #[tokio::test]
    async fn find_script_parses_cleanly() {
        let script = find_script(&[PathBuf::from(r"C:\Users\O'Brien\Downloads\win.iso")]);
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    }

    /// #274. Windows 10 1809 to 2004, LTSC 2019 included, has no
    /// `DisplayVersion`: the script's line about this PC ends in a tab.
    #[test]
    fn a_windows_without_a_display_version_still_finds_its_image() {
        let ltsc = format!(
            "WINDOWS\tEnterpriseS\t17763\t\r\n{}{}",
            image_line(1, "EnterpriseS", "10.0.17763.1", r"E:\sources\install.wim"),
            image_line(2, "Professional", "10.0.17763.1", r"E:\sources\install.wim"),
        );
        let media = Media::parse(&ltsc);
        let windows = media.windows.as_ref().expect("the line about this PC");
        assert_eq!(
            (windows.edition.as_str(), windows.build),
            ("EnterpriseS", 17763)
        );
        assert_eq!(windows.display_version, "");
        assert_eq!(media.best().map(|image| image.index), Some(1));
    }

    #[test]
    fn the_current_iso_is_asked_for() {
        let windows = Media::parse(THIS_PC).windows.unwrap();
        assert_eq!(windows.iso_to_get(), "the current Windows 11 ISO");
        assert_eq!(windows.download_page(), "windows11");
        let windows_10 = Media::parse("WINDOWS\tProfessional\t19045\t22H2\r\n")
            .windows
            .unwrap();
        assert_eq!(windows_10.iso_to_get(), "the current Windows 10 ISO");
        assert_eq!(windows_10.download_page(), "windows10");
    }

    #[test]
    fn isos_are_quoted_into_the_scripts() {
        let script = find_script(&[PathBuf::from(r"C:\Users\O'Brien\Downloads\win.iso")]);
        assert!(
            script.contains(r"foreach ($iso in @('C:\Users\O''Brien\Downloads\win.iso'))"),
            "{script}"
        );
        assert!(find_script(&[]).contains("foreach ($iso in @())"));
        assert_eq!(
            dismount_script(&[r"C:\a.iso".to_string()]),
            r"foreach ($iso in @('C:\a.iso')) { Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null }"
        );
    }

    #[test]
    fn only_isos_are_taken_from_downloads_the_newest_first() {
        let folder = TempDir::new("isos_downloads");
        let old = crate::utils::acl::plain(
            &std::fs::canonicalize(folder.write_file("old.ISO", b"")).unwrap(),
        );
        folder.write_file("notes.txt", b"");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let new = crate::utils::acl::plain(
            &std::fs::canonicalize(folder.write_file("new.iso", b"")).unwrap(),
        );
        let isos = isos_in(folder.path());
        assert_eq!(isos, vec![new, old]);
    }

    #[cfg(windows)]
    #[test]
    fn pin_isos_in_rejects_junction_downloads_and_junction_ancestors() {
        use std::os::windows::process::CommandExt;

        let dir = TempDir::new("isos_junction");
        let real_downloads = dir.create_dir("real_downloads");
        std::fs::write(real_downloads.join("win11.iso"), b"fake-iso").unwrap();

        // 1. Downloads itself is an NTFS junction -> must be rejected.
        let junction_downloads = dir.join("junction_downloads");
        let status =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&junction_downloads)
                .arg(&real_downloads)
                .creation_flags(0x0800_0000)
                .output()
                .expect("mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: {:?}",
            String::from_utf8_lossy(&status.stderr)
        );
        assert!(
            pin_isos_in(&junction_downloads).is_empty(),
            "junction Downloads folder must be rejected"
        );
        assert!(isos_in(&junction_downloads).is_empty());

        // 2. An ancestor of Downloads is an NTFS junction -> must be rejected.
        let real_profile = dir.create_dir("real_profile");
        let nested_downloads = real_profile.join("Downloads");
        std::fs::create_dir_all(&nested_downloads).unwrap();
        std::fs::write(nested_downloads.join("win11.iso"), b"fake-iso").unwrap();

        let junction_profile = dir.join("junction_profile");
        let status =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&junction_profile)
                .arg(&real_profile)
                .creation_flags(0x0800_0000)
                .output()
                .expect("mklink /J");
        assert!(status.status.success());
        assert!(
            pin_isos_in(&junction_profile.join("Downloads")).is_empty(),
            "Downloads beneath a junction ancestor must be rejected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn pin_isos_in_blocks_downloads_and_iso_swap_while_held() {
        let dir = TempDir::new("isos_pin_lock");
        let downloads = dir.create_dir("Downloads");
        let iso = downloads.join("Win11.iso");
        std::fs::write(&iso, b"iso-bytes").unwrap();
        let expected_iso = crate::utils::acl::plain(&std::fs::canonicalize(&iso).unwrap());

        let pinned = pin_isos_in(&downloads);
        assert_eq!(pinned.paths(), std::slice::from_ref(&expected_iso));

        // While pinned without FILE_SHARE_DELETE, neither Downloads nor the
        // candidate ISO can be renamed or deleted to swap in a junction/UNC link.
        let renamed_downloads = dir.join("Downloads_swapped");
        assert!(
            std::fs::rename(&downloads, &renamed_downloads).is_err(),
            "pinned Downloads directory must not be renamable while handles are held"
        );
        let renamed_iso = downloads.join("Win11_swapped.iso");
        assert!(
            std::fs::rename(&iso, &renamed_iso).is_err(),
            "pinned ISO file must not be renamable while handles are held"
        );
        assert!(
            std::fs::remove_file(&iso).is_err(),
            "pinned ISO file must not be deletable while handles are held"
        );

        // Read access (as used by Get-DiskImage / Mount-DiskImage) remains allowed.
        let content = std::fs::read(&expected_iso).expect("pinned ISO must remain readable");
        assert_eq!(content, b"iso-bytes");

        // Once dropped, the handles are released and normal cleanup works.
        drop(pinned);
        std::fs::rename(&iso, &renamed_iso).expect("ISO should be renamable after pin drops");
        std::fs::rename(&downloads, &renamed_downloads)
            .expect("Downloads should be renamable after pin drops");
    }

    #[test]
    fn unc_and_traversal_paths_are_rejected_from_isos_in_and_scripts() {
        for bad_dir in [
            Path::new(r"\\fileserver\users\alice\Downloads"),
            Path::new(r"\\?\UNC\fileserver\users\alice\Downloads"),
            Path::new(r"C:\Users\alice\..\Downloads"),
        ] {
            assert!(
                isos_in(bad_dir).is_empty(),
                "must reject non-local/traversal dir: {}",
                bad_dir.display()
            );
        }

        let hostile = vec![
            PathBuf::from(r"\\fileserver\users\alice\Downloads\win11.iso"),
            PathBuf::from(r"\\?\UNC\fileserver\share\win11.iso"),
            PathBuf::from(r"C:\Users\alice\..\win11.iso"),
            PathBuf::from("C:\\Users\\alice\\bad\n.iso"),
        ];
        assert!(find_script(&hostile).contains("foreach ($iso in @())"));
        assert!(attached_script(&hostile).contains("foreach ($iso in @())"));

        let mut mixed = hostile;
        mixed.push(PathBuf::from(r"C:\Users\alice\Downloads\local.iso"));
        let find = find_script(&mixed);
        assert!(find.contains(r"@('C:\Users\alice\Downloads\local.iso')"));
        assert!(!find.contains("fileserver"));
        let attached = attached_script(&mixed);
        assert!(attached.contains(r"@('C:\Users\alice\Downloads\local.iso')"));
        assert!(!attached.contains("fileserver"));
    }
}
