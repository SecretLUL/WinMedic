//! Shared low-level Windows machine queries (installed RAM, drive types, and
//! path existence probes) used by multiple diagnostic modules.

use std::path::{Component, Path, Prefix};
use std::sync::Arc;

/// Physical memory in bytes, 0 when it is not known. A function, so that a
/// test can pick the machine.
pub type RamSource = Arc<dyn Fn() -> u64 + Send + Sync>;

/// `GlobalMemoryStatusEx`, the same number `Win32_ComputerSystem` reports as
/// `TotalPhysicalMemory`.
///
/// `sysinfo` returns a `Result` from `System::new()`. On Windows it is always
/// `Ok`; an error reads as 0, which is what `sysinfo` already reports when
/// `GlobalMemoryStatusEx` itself fails. At 0 a finding can be missed but none
/// is invented: no page file is "critical at this RAM size", the size checks
/// fall back to their fixed floors, and no service split threshold is above it.
pub fn real_ram() -> RamSource {
    Arc::new(|| {
        let Ok(mut system) = sysinfo::System::new() else {
            return 0;
        };
        system.refresh_memory_specifics(sysinfo::MemoryRefreshKind::nothing().with_ram());
        system.total_memory()
    })
}

/// What `GetDriveTypeW` reports for the root of a drive letter. A function,
/// so that a test can pick the drives.
pub type DriveTypeSource = Arc<dyn Fn(char) -> u32 + Send + Sync>;

/// `GetDriveTypeW`: a disk of this PC. A network drive is 4, a removable
/// one 2, and a letter nothing is mounted at 1.
pub const DRIVE_FIXED: u32 = 3;

/// `GetDriveTypeW` of `X:\`. It reads the drive table without touching the
/// drive, so a share that does not answer cannot stall the scan.
#[cfg(windows)]
pub fn real_drive_type() -> DriveTypeSource {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    Arc::new(|letter| {
        let root: Vec<u16> = format!("{letter}:\\")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        unsafe { GetDriveTypeW(root.as_ptr()) }
    })
}

#[cfg(not(windows))]
pub fn real_drive_type() -> DriveTypeSource {
    Arc::new(|_| 0)
}

/// Whether `path` names a file by the letter of a fixed drive of this PC
/// (`C:\...`, `\\?\C:\...`). A share, `\\?\UNC\...` and `\\.\...` are
/// not drive letters, and a mapped, removable or absent drive is no fixed
/// one: only on a fixed drive does a missing file prove a program is gone.
pub fn on_fixed_drive(path: &Path, drive_type: &dyn Fn(char) -> u32) -> bool {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return false;
    };
    drive_type(char::from(letter).to_ascii_uppercase()) == DRIVE_FIXED
}

/// Whether Windows says the file at `path` is not there. Any other answer
/// leaves it open: a BitLocker volume that is still locked or a disk with a
/// damaged file system is a fixed drive too, and `Path::exists` is false for
/// every error. A program that could not be looked at counted as deleted,
/// and its autostart entry was deleted or its task switched off (#268).
pub fn is_gone(path: &Path) -> bool {
    matches!(path.try_exists(), Ok(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_drive_detection_accepts_disk_and_verbatim_disk_only() {
        let drives = |letter: char| match letter {
            'C' => DRIVE_FIXED,
            'Z' => 4, // network
            _ => 1,   // no root dir
        };
        assert!(on_fixed_drive(
            Path::new(r"C:\Program Files\app.exe"),
            &drives
        ));
        assert!(on_fixed_drive(Path::new(r"c:\tool.exe"), &drives));
        assert!(on_fixed_drive(Path::new(r"\\?\C:\tool.exe"), &drives));
        assert!(!on_fixed_drive(Path::new(r"Z:\tool.exe"), &drives));
        assert!(!on_fixed_drive(
            Path::new(r"\\server\share\tool.exe"),
            &drives
        ));
        assert!(!on_fixed_drive(Path::new(r"relative\tool.exe"), &drives));
    }

    #[test]
    fn is_gone_distinguishes_existing_from_missing_files() {
        let dir = crate::utils::test_tmp::TempDir::new("system_info_is_gone");
        let existing = dir.path().join("present.txt");
        std::fs::write(&existing, b"ok").unwrap();
        assert!(!is_gone(&existing));
        assert!(is_gone(&dir.path().join("absent.txt")));
    }

    #[cfg(windows)]
    #[test]
    fn real_ram_reports_positive_memory_on_windows() {
        let bytes = real_ram()();
        assert!(bytes > 0);
    }
}
