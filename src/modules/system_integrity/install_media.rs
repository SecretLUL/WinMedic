//! Windows installation media discovery and mounting as a DISM repair source.

use crate::utils::cmd::{CmdOutput, ps_single_quoted};
use std::path::{Path, PathBuf};

/// DISM exit codes indicating no repair source (`0x800F081F`, `0x800F0906`, `0x800F0907`, `0x800F0915`).
pub const SOURCE_MISSING: [u32; 4] = [0x800F_081F, 0x800F_0906, 0x800F_0907, 0x800F_0915];
const MAX_ISOS: usize = 3;

pub fn source_missing(out: &CmdOutput) -> bool {
    out.exit_code
        .is_some_and(|code| SOURCE_MISSING.contains(&(code as u32)))
}

fn starts_with_drive_root(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

fn is_local_drive_dir(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        !has_control_chars(s)
            && starts_with_drive_root(s)
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
    })
}

#[cfg(windows)]
fn is_local_volume_root(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let Some(s) = path.to_str().filter(|s| starts_with_drive_root(s)) else {
        return false;
    };
    let root = format!("{}:\\", s.as_bytes()[0] as char);
    let wide: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(Some(0))
        .collect();
    matches!(unsafe { GetDriveTypeW(wide.as_ptr()) }, 2 | 3 | 6)
}

#[cfg(not(windows))]
fn is_local_volume_root(path: &Path) -> bool {
    is_local_drive_dir(path)
}

/// Verified local `.iso` paths pinned without `FILE_SHARE_DELETE` to prevent TOCTOU swaps.
#[derive(Debug, Default)]
pub struct PinnedIsos {
    paths: Vec<PathBuf>,
    _handles: Vec<std::fs::File>,
}

impl PinnedIsos {
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

fn pin_local_downloads_dir(folder: &Path) -> Option<crate::utils::acl::PinnedDir> {
    if !is_local_drive_dir(folder) || !is_local_volume_root(folder) {
        return None;
    }
    let pinned = crate::utils::acl::pin_dir(
        folder,
        false,
        crate::utils::acl::DirAccess::AdminOnly,
        false,
    )
    .ok()?;
    (is_local_drive_dir(pinned.path()) && is_local_volume_root(pinned.path())).then_some(pinned)
}

fn pin_local_iso_file(
    pinned_dir: &crate::utils::acl::PinnedDir,
    entry_name: &std::ffi::OsStr,
) -> Option<(std::time::SystemTime, PathBuf, std::fs::File)> {
    if !crate::utils::acl::is_single_normal_name(entry_name) {
        return None;
    }
    let candidate = pinned_dir.path().join(entry_name);
    if !candidate.to_str().is_some_and(is_valid_iso_path) {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    let handle = pinned_dir.open_file(entry_name, &mut opts, 0, false).ok()?;
    let meta = handle.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(windows)]
    let final_iso = crate::utils::acl::final_path_of_file(&handle).ok()?;
    #[cfg(not(windows))]
    let final_iso = candidate;
    if !final_iso.to_str().is_some_and(is_valid_iso_path) || !is_local_volume_root(&final_iso) {
        return None;
    }
    #[cfg(windows)]
    if !final_iso
        .parent()
        .is_some_and(|p| crate::utils::acl::same_final_path(pinned_dir.path(), p))
    {
        return None;
    }
    Some((meta.modified().ok()?, final_iso, handle))
}

/// Pin up to [`MAX_ISOS`] newest local `.iso` files directly inside `folder`.
pub fn pin_isos_in(folder: &Path) -> PinnedIsos {
    let Some(pinned_dir) = pin_local_downloads_dir(folder) else {
        return PinnedIsos::default();
    };
    let Ok(entries) = std::fs::read_dir(pinned_dir.path()) else {
        return PinnedIsos::default();
    };
    let mut isos: Vec<_> = entries
        .filter_map(Result::ok)
        .filter_map(|e| pin_local_iso_file(&pinned_dir, &e.file_name()))
        .collect();
    isos.sort_by_key(|(modified, _, _)| std::cmp::Reverse(*modified));
    isos.truncate(MAX_ISOS);
    if isos.is_empty() {
        return PinnedIsos::default();
    }
    let mut handles = Vec::with_capacity(1 + isos.len());
    handles.push(pinned_dir.into_leaf_handle());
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

pub fn isos_in(folder: &Path) -> Vec<PathBuf> {
    pin_isos_in(folder).paths
}

fn ps_list(isos: &[String]) -> String {
    format!(
        "@({})",
        isos.iter()
            .map(|i| ps_single_quoted(i))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn valid_iso_strings(isos: &[PathBuf]) -> Vec<String> {
    isos.iter()
        .filter_map(|p| {
            p.to_str()
                .filter(|s| is_valid_iso_path(s))
                .map(str::to_string)
        })
        .collect()
}

/// Mount unmounted `isos` and list Windows images as tab-separated lines.
/// Control characters are stripped from WIM metadata to prevent line injection.
pub fn find_script(isos: &[PathBuf]) -> String {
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
        isos = ps_list(&valid_iso_strings(isos))
    )
}

pub fn attached_script(isos: &[PathBuf]) -> String {
    format!(
        "foreach ($iso in {}) {{ if ((Get-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue).Attached) {{ \"ATTACHED`t$iso\" }} }}",
        ps_list(&valid_iso_strings(isos))
    )
}

pub fn attached(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.trim_end().strip_prefix("ATTACHED\t"))
        .map(str::to_string)
        .collect()
}

pub fn dismount_script(isos: &[String]) -> String {
    format!(
        "foreach ($iso in {}) {{ Dismount-DiskImage -ImagePath $iso -ErrorAction SilentlyContinue | Out-Null }}",
        ps_list(isos)
    )
}

fn is_windows_11(build: u32) -> bool {
    build >= 22000
}

/// Strictly `<DriveLetter>:\sources\install.(wim|esd)` to guard elevated `dism.exe /Source:`.
pub fn is_valid_image_file(file: &str) -> bool {
    !has_control_chars(file)
        && starts_with_drive_root(file)
        && (file[3..].eq_ignore_ascii_case(r"sources\install.wim")
            || file[3..].eq_ignore_ascii_case(r"sources\install.esd"))
}

pub(crate) fn is_valid_iso_path(path: &str) -> bool {
    !has_control_chars(path)
        && path.len() >= 8
        && starts_with_drive_root(path)
        && path.to_ascii_lowercase().ends_with(".iso")
        && !Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThisWindows {
    pub edition: String,
    pub build: u32,
    pub display_version: String,
}

impl ThisWindows {
    fn is_windows_11(&self) -> bool {
        is_windows_11(self.build)
    }
    pub fn iso_to_get(&self) -> String {
        format!(
            "the current {} ISO",
            if self.is_windows_11() {
                "Windows 11"
            } else {
                "Windows 10"
            }
        )
    }
    pub fn download_page(&self) -> &'static str {
        if self.is_windows_11() {
            "windows11"
        } else {
            "windows10"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaImage {
    pub index: u32,
    pub edition: String,
    pub version: String,
    pub languages: String,
    pub file: String,
}

impl MediaImage {
    fn build(&self) -> Option<u32> {
        self.version.split('.').nth(2)?.parse().ok()
    }
    fn version_key(&self) -> Vec<u32> {
        self.version
            .split('.')
            .filter_map(|p| p.parse().ok())
            .collect()
    }
    pub fn dism_source(&self) -> String {
        let kind = if self.file.to_ascii_lowercase().ends_with(".esd") {
            "esd"
        } else {
            "wim"
        };
        format!("/Source:{kind}:{}:{}", self.file, self.index)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Media {
    pub windows: Option<ThisWindows>,
    pub images: Vec<MediaImage>,
    pub mounted: Vec<String>,
    pub isos: Vec<(char, String)>,
    pub failed: Vec<String>,
}

impl Media {
    pub fn parse(stdout: &str) -> Self {
        let mut media = Media::default();
        for line in stdout.lines() {
            // Split before trimming so an empty trailing DisplayVersion field stays present.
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
                            edition: (*edition).to_string(),
                            build,
                            display_version: (*display_version).to_string(),
                        });
                    }
                }
                ["MOUNTED", iso] if is_valid_iso_path(iso) => {
                    media.mounted.push((*iso).to_string())
                }
                ["ISO", letter, iso] => {
                    if let Some(l) = letter.chars().next().filter(char::is_ascii_alphabetic)
                        && is_valid_iso_path(iso)
                    {
                        media.isos.push((l, (*iso).to_string()));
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
                            edition: (*edition).to_string(),
                            version: (*version).to_string(),
                            languages: (*languages).to_string(),
                            file: (*file).to_string(),
                        });
                    }
                }
                ["FAILED", what, message] => media.failed.push(format!("{what}: {message}")),
                _ => {}
            }
        }
        media
    }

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

    pub fn best(&self) -> Option<&MediaImage> {
        let windows = self.windows.as_ref()?;
        self.images
            .iter()
            .filter(|i| i.edition.eq_ignore_ascii_case(&windows.edition))
            .filter(|i| {
                i.build()
                    .is_some_and(|b| is_windows_11(b) == is_windows_11(windows.build))
            })
            .max_by_key(|i| (i.build() == Some(windows.build), i.version_key()))
    }

    pub fn origin(&self, image: &MediaImage) -> String {
        let letter = image.file.chars().next().map(|c| c.to_ascii_uppercase());
        self.isos
            .iter()
            .find(|(d, _)| Some(d.to_ascii_uppercase()) == letter)
            .map(|(_, iso)| iso.rsplit('\\').next().unwrap_or(iso).to_string())
            .unwrap_or_else(|| format!("drive {}:", letter.unwrap_or('?')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::decode::decode_output;
    use crate::utils::test_tmp::TempDir;

    const MOUNTED_IT: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_install_media_mount.bin");
    const MOUNTED_ALREADY: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_install_media_mounted.bin");
    const NOT_AN_ISO: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_install_media_not_an_iso.bin");
    const ISO: &str = r"C:\Users\user\Downloads\Win11_25H2_German_x64_v2.iso";
    const THIS_PC: &str = "WINDOWS\tProfessional\t26200\t25H2\r\n";

    fn img(idx: u32, ed: &str, ver: &str, f: &str) -> String {
        format!("IMAGE\t{idx}\t{ed}\t{ver}\tde-DE\t{f}\r\n")
    }

    #[test]
    fn dism_hresult_and_real_fixture_selection() {
        assert!(source_missing(&CmdOutput::with_output(-2146498283, "", "")));
        assert!(source_missing(&CmdOutput::with_output(
            0x800F_081Fu32 as i32,
            "",
            ""
        )));
        assert!(!source_missing(&CmdOutput::with_output(11, "", "")));

        let m = Media::parse(&decode_output(MOUNTED_IT));
        assert_eq!(m.mounted, vec![ISO.to_string()]);
        let best = m.best().unwrap();
        assert_eq!(
            (best.index, best.dism_source().as_str()),
            (5, r"/Source:wim:D:\sources\install.wim:5")
        );

        let already = Media::parse(&decode_output(MOUNTED_ALREADY));
        assert!(already.mounted.is_empty() && already.best().map(|i| i.index) == Some(5));

        let bad = Media::parse(&decode_output(NOT_AN_ISO));
        assert!(bad.failed.len() == 1 && bad.mounted.is_empty() && bad.best().is_some());

        let m_build = Media::parse(&format!(
            "{THIS_PC}{}{}",
            img(5, "Professional", "10.0.26300.1", r"E:\sources\install.wim"),
            img(6, "Professional", "10.0.26200.6", r"F:\sources\install.wim")
        ));
        assert_eq!(m_build.best().unwrap().index, 6);
        let w10 = format!(
            "{THIS_PC}{}",
            img(6, "Professional", "10.0.19041.5", r"E:\sources\install.wim")
        );
        assert_eq!(Media::parse(&w10).best(), None);
        let ent = decode_output(MOUNTED_IT).replace("WINDOWS\tProfessional", "WINDOWS\tEnterprise");
        assert_eq!(Media::parse(&ent).best(), None);
        let ltsc = Media::parse(&format!(
            "WINDOWS\tEnterpriseS\t17763\t\r\n{}",
            img(1, "EnterpriseS", "10.0.17763.1", r"E:\sources\install.wim")
        ));
        assert_eq!(ltsc.best().map(|i| i.index), Some(1));
    }

    #[test]
    fn parse_and_scripts_reject_unc_traversal_and_control_chars() {
        let hostile = format!(
            "{THIS_PC}\
             MOUNTED\t\\\\attacker\\share\\evil.iso\r\n\
             MOUNTED\tC:\\Users\\user\\..\\Windows\\evil.iso\r\n\
             MOUNTED\tC:\\Users\\user\\Downloads\\good.iso\r\n\
             IMAGE\t1\tProfessional\t10.0.26200.8037\ten-US\t\\\\attacker\\share\\install.wim\r\n\
             IMAGE\t2\tProfessional\t10.0.26200.8037\ten-US\tD:\\sources\\..\\install.wim\r\n\
             IMAGE\t3\tProfessional\x07\t10.0.26200.8037\ten-US\tD:\\sources\\install.wim\r\n\
             IMAGE\t5\tProfessional\t10.0.26200.8037\ten-US\tD:\\sources\\install.wim\r\n"
        );
        let mut media = Media::parse(&hostile);
        assert_eq!((media.images.len(), media.images[0].index), (1, 5));
        assert_eq!(media.mounted, vec![r"C:\Users\user\Downloads\good.iso"]);
        media.retain_mounted_from(&[PathBuf::from(r"C:\Users\user\Downloads\other.iso")]);
        assert!(media.mounted.is_empty());

        for bad in [
            Path::new(r"\\fileserver\users\alice\Downloads"),
            Path::new(r"C:\Users\alice\..\Downloads"),
        ] {
            assert!(isos_in(bad).is_empty());
        }
        let mixed = vec![
            PathBuf::from(r"\\fileserver\share\win11.iso"),
            PathBuf::from("C:\\Users\\alice\\bad\n.iso"),
            PathBuf::from(r"C:\Users\alice\Downloads\local.iso"),
        ];
        assert!(find_script(&mixed).contains(r"@('C:\Users\alice\Downloads\local.iso')"));
        assert!(!find_script(&mixed).contains("fileserver"));
    }

    #[cfg(windows)]
    #[test]
    fn pin_isos_in_rejects_junctions_and_blocks_swaps() {
        use std::os::windows::process::CommandExt;
        let mk_j = |l: &Path, t: &Path| {
            assert!(
                std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                    .args(["/c", "mklink", "/J"])
                    .arg(l)
                    .arg(t)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        };
        let dir = TempDir::new("isos_junc");
        let real_dl = dir.create_dir("real_dl");
        std::fs::write(real_dl.join("win11.iso"), b"iso").unwrap();
        let j_dl = dir.join("j_dl");
        mk_j(&j_dl, &real_dl);
        assert!(pin_isos_in(&j_dl).is_empty() && isos_in(&j_dl).is_empty());
        let _ = std::fs::remove_dir(&j_dl);

        let j_iso = real_dl.join("planted.iso");
        let other = dir.create_dir("other");
        mk_j(&j_iso, &other);
        let pinned = pin_isos_in(&real_dl);
        assert_eq!(pinned.paths().len(), 1);
        assert!(std::fs::rename(&real_dl, dir.join("swapped")).is_err());
        assert!(std::fs::remove_file(real_dl.join("win11.iso")).is_err());
        assert_eq!(std::fs::read(&pinned.paths()[0]).unwrap(), b"iso");
        drop(pinned);
        let _ = std::fs::remove_dir(&j_iso);
    }
}
