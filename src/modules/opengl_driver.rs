//! A graphics card whose OpenGL driver Windows cannot find.
//!
//! A graphics driver registers its OpenGL driver in the card's driver key,
//! `OpenGLDriverName` for 64-bit programs and `OpenGLDriverNameWow` for 32-bit
//! ones, and Windows' `opengl32.dll` loads the file named there. When that
//! file is gone, an OpenGL program gets Windows' own OpenGL 1.1, which draws
//! in software, and most do not start: Minecraft stops at its first OpenGL
//! call. Direct3D goes on working, and Device Manager reports nothing.
//!
//! That is how it was found. After the graphics card's driver, Windows Update
//! installed an old driver for the processor's graphics, and the OpenGL
//! entries of both were pointed into another package of the driver store,
//! which does not hold those files.
//!
//! An entry is judged only in the form current drivers write it: one path into
//! the driver store, `<SystemRoot>\System32\DriverStore\FileRepository\<package>\...`,
//! which 32-bit programs reach without redirection too. A bare file name
//! (loaded from System32), a path anywhere else, a variable, a virtual
//! machine's `HostDriverStore`, several strings, and a path `reg query` may
//! not have printed whole (a `?`, a character outside ASCII) are left alone:
//! rather no finding than a made-up one.
//!
//! What it is pointed back at is the file of the same name in the folder the
//! same card loads its Direct3D driver from, the first path of
//! `UserModeDriverName` (`UserModeDriverNameWow` for 32 bits): the card's own
//! driver package, which is there as long as Direct3D works. A captured AMD
//! card has both drivers side by side, each name once in its package. Nothing
//! is searched for; where that file is not, the finding is advice.
//!
//! `OpenGLVendorName`, which AMD's drivers add, names files of a further
//! package that Windows does not load itself. It is not checked.

use crate::engine::issue::{BY_HAND, Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::Repaired;
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, windows_root};
use crate::utils::pnp::{PnpDevice, slug};
use crate::utils::registry::{self, RegKeyValues, RegValue};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The findings' id prefix; the card's instance ID follows.
pub const ID_PREFIX: &str = "dev_opengl_";

/// The setup class of display adapters, the first part of their driver keys.
const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";

/// Where the driver keys are.
const CLASS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Class";

/// Each OpenGL entry, and the Direct3D entry for the same programs.
const ENTRIES: [(&str, &str); 2] = [
    ("OpenGLDriverName", "UserModeDriverName"),
    ("OpenGLDriverNameWow", "UserModeDriverNameWow"),
];

/// The graphics cards among `devices` that work: those whose driver key is
/// one of the display adapters' class. A card that reports a problem is the
/// devices check's, which restarts it.
pub fn graphics_cards(devices: &[PnpDevice]) -> impl Iterator<Item = &PnpDevice> {
    devices.iter().filter(|device| {
        device.problem == 0
            && device
                .driver
                .split_once('\\')
                .is_some_and(|(class, number)| {
                    class.eq_ignore_ascii_case(DISPLAY_CLASS)
                        && number.len() == 4
                        && number.bytes().all(|b| b.is_ascii_digit())
                })
    })
}

/// The id of the finding about `card`.
pub fn issue_id(card: &PnpDevice) -> String {
    format!("{ID_PREFIX}{}", slug(&card.instance_id))
}

/// The driver key of `card`, as `reg` takes it.
fn driver_key(card: &PnpDevice) -> String {
    format!(r"{CLASS_KEY}\{}", card.driver)
}

/// The driver store: as the registry spells it, and where its files are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverStore {
    /// `C:\Windows\System32\DriverStore\FileRepository`, compared without
    /// regard to case, as Windows compares paths.
    pub registered: String,
    /// Where a file under it is looked for: that same folder, but in tests.
    pub on_disk: PathBuf,
}

impl DriverStore {
    /// This Windows' driver store.
    pub fn of_this_windows() -> Self {
        let on_disk = windows_root().join(r"System32\DriverStore\FileRepository");
        let registered = on_disk.to_string_lossy().into_owned();
        Self {
            registered,
            on_disk,
        }
    }

    /// Where `path`, as the registry holds it, is on disk, if it is a path
    /// this check judges: a file in a package of the driver store, printed
    /// whole.
    fn on_disk(&self, path: &str) -> Option<PathBuf> {
        // `reg query` joins the strings of a multi-string with `\0`, so a
        // path with it (a folder `0409`) cannot be told from two strings.
        if !path.is_ascii() || path.contains(['?', '/', '%', '\0']) || path.contains(r"\0") {
            return None;
        }
        let below = path
            .get(..self.registered.len())
            .filter(|root| root.eq_ignore_ascii_case(&self.registered))
            .and_then(|_| path.get(self.registered.len()..))?
            .strip_prefix('\\')?;
        let parts: Vec<&str> = below.split('\\').collect();
        // The package, then the file, perhaps in folders of the package.
        let whole = parts.len() >= 2
            && parts.iter().all(|part| {
                !part.is_empty()
                    && part.trim() == *part
                    && !part.ends_with('.')
                    && !part.contains(':')
            });
        whole.then(|| {
            parts
                .iter()
                .fold(self.on_disk.clone(), |path, part| path.join(part))
        })
    }

    /// Whether `path` is a file in the driver store.
    fn is_file(&self, path: &str) -> bool {
        self.on_disk(path).is_some_and(|file| file.is_file())
    }

    /// Whether `path` is in the driver store and nothing is there. A path
    /// whose state cannot be told is not.
    fn is_gone(&self, path: &str) -> bool {
        self.on_disk(path)
            .is_some_and(|file| matches!(file.try_exists(), Ok(false)))
    }
}

/// An OpenGL entry that names a file that is not there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Broken {
    /// `OpenGLDriverName` or `OpenGLDriverNameWow`.
    name: &'static str,
    /// `REG_MULTI_SZ` or `REG_SZ`, which the repair writes again.
    kind: String,
    path: String,
    /// The file of the same name beside the card's Direct3D driver, or why
    /// there is none.
    replacement: Result<String, String>,
}

/// The values of `key` itself, or why they could not be read.
async fn read_key(runner: &dyn CommandRunner, key: &str) -> Result<RegKeyValues, String> {
    let wanted = registry::expand_hive(key);
    registry::query(runner, key, false)
        .await?
        .and_then(|keys| {
            keys.into_iter()
                .find(|found| found.key.eq_ignore_ascii_case(&wanted))
        })
        .ok_or_else(|| format!("{key} could not be read"))
}

/// A string or a multi-string, the forms an entry takes.
fn text(value: &RegValue) -> Option<&RegValue> {
    matches!(value.kind.as_str(), "REG_SZ" | "REG_MULTI_SZ").then_some(value)
}

/// The OpenGL entries among `values` that name a file in the driver store
/// that is not there.
fn broken_entries(store: &DriverStore, values: &RegKeyValues) -> Vec<Broken> {
    ENTRIES
        .into_iter()
        .filter_map(|(name, direct3d)| {
            let value = values.value(name).and_then(text)?;
            if !store.is_gone(&value.data) {
                return None;
            }
            Some(Broken {
                name,
                kind: value.kind.clone(),
                path: value.data.clone(),
                replacement: beside(
                    store,
                    values.value(direct3d).and_then(text),
                    direct3d,
                    &value.data,
                ),
            })
        })
        .collect()
}

/// The file named like `path` in the folder of the first file that
/// `direct3d`, the Direct3D entry `entry`, names, when both are files in the
/// driver store; or why there is none.
fn beside(
    store: &DriverStore,
    direct3d: Option<&RegValue>,
    entry: &str,
    path: &str,
) -> Result<String, String> {
    // A `\0` inside the first path (a folder `0409`) cuts it short, and what
    // is left of it is no file.
    let folder = direct3d
        .and_then(|value| value.data.split(r"\0").next())
        .filter(|first| store.is_file(first))
        .and_then(|first| first.rsplit_once('\\'))
        .map(|(folder, _)| folder)
        .ok_or_else(|| {
            format!("Its Direct3D driver ({entry}) is not a file in the driver store, so there is no folder to look in")
        })?;
    let name = path.rsplit_once('\\').map_or(path, |(_, name)| name);
    let replacement = format!(r"{folder}\{name}");
    if store.is_file(&replacement) {
        Ok(replacement)
    } else {
        Err(format!(
            "The folder of its Direct3D driver has no {name} either: {folder}"
        ))
    }
}

/// Who made the card's driver, after its key.
fn provider(values: &RegKeyValues) -> String {
    values
        .value("ProviderName")
        .map(|value| value.data.trim())
        .filter(|name| !name.is_empty())
        .unwrap_or("the graphics card's maker")
        .to_string()
}

/// The finding about `card` when one of its OpenGL entries names a file that
/// is not there, or why its driver key could not be read.
pub async fn finding(
    runner: &dyn CommandRunner,
    store: &DriverStore,
    card: &PnpDevice,
    module_id: &str,
    backing_up: bool,
) -> Result<Option<Issue>, String> {
    let key = driver_key(card);
    let values = read_key(runner, &key).await?;
    let broken = broken_entries(store, &values);
    if broken.is_empty() {
        return Ok(None);
    }

    let value = |name| values.value(name).map_or("?", |v| v.data.as_str());
    let mut details = format!(
        "Graphics card: {}\nInstance ID: {}\nDriver: {} {} ({})\nDriver key: {key}",
        if card.name.is_empty() {
            "(no name)"
        } else {
            &card.name
        },
        card.instance_id,
        value("ProviderName"),
        value("DriverVersion"),
        value("InfPath")
    );
    for entry in &broken {
        details.push_str(&format!(
            "\n{} ({}): {} - does not exist\n  {}",
            entry.name,
            entry.kind,
            entry.path,
            match &entry.replacement {
                Ok(file) => format!("Beside its Direct3D driver: {file}"),
                Err(why) => why.clone(),
            }
        ));
    }
    let broken_for = |name| broken.iter().any(|entry| entry.name == name);
    let programs = match (broken_for(ENTRIES[0].0), broken_for(ENTRIES[1].0)) {
        (true, true) => "Games and programs that draw with OpenGL, Minecraft among them,",
        (true, false) => "64-bit games and programs that draw with OpenGL, Minecraft among them,",
        _ => "32-bit games and programs that draw with OpenGL",
    };
    let issue = |recommendation: String, steps| {
        Issue::new(
            issue_id(card),
            module_id,
            format!("Windows cannot find the OpenGL driver of {}", card.label()),
            "Devices & Drivers",
            Severity::Warning,
            RiskScore::High,
            format!(
                "{programs} get only Windows' own OpenGL 1.1, which draws in software, and most of them do not start. Direct3D goes on working, and Device Manager shows nothing wrong. A driver Windows Update installs for a second graphics adapter, often an older one, can leave a card like this."
            ),
            details.clone(),
            recommendation,
            steps,
        )
    };

    let provider = provider(&values);
    let replacements: Option<Vec<&str>> = broken
        .iter()
        .map(|entry| entry.replacement.as_deref().ok())
        .collect();
    let Some(replacements) = replacements else {
        return Ok(Some(
            issue(
                format!("Install the graphics driver from {provider} again"),
                vec![format!(
                    "Download the current driver for {} from the website of {provider} and install it: that registers its OpenGL driver again.",
                    card.label()
                )],
            )
            .with_advice_only(),
        ));
    };

    let mut steps = Vec::new();
    if backing_up {
        for entry in &broken {
            steps.push(format!(
                "Back up {} of {key} to the registry backups",
                entry.name
            ));
        }
    }
    for (entry, replacement) in broken.iter().zip(&replacements) {
        steps.push(format!(
            "reg add \"{key}\" /v {} /t {} /d \"{replacement}\" /f",
            entry.name, entry.kind
        ));
    }
    steps.push("Read the entries back and check that the files are there".to_string());
    steps.push(format!("{BY_HAND}Restart Windows"));
    let mut issue = issue(
        "Point the OpenGL entries back at the card's own driver files, then restart Windows"
            .to_string(),
        steps,
    )
    // Windows reads the entries only as it starts: on the development PC,
    // neither a broken entry nor the repaired one took effect before a
    // restart.
    .with_requires_reboot(true)
    .with_benefit(RepairBenefit::OpenGl)
    .with_pace(RepairPace::Quick);
    issue.is_selected = false;
    Ok(Some(issue))
}

/// Point the OpenGL entries of the card `issue_id` names at the files beside
/// its Direct3D driver: after backing each up into `backups`, when that is
/// given, and reading each back.
///
/// Everything is found again first. A card that is gone, or whose entries
/// name files that are there by now, is left as it is.
pub async fn repair(
    runner: &dyn CommandRunner,
    store: &DriverStore,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<String, String> {
    repair_status(runner, store, issue_id, backups)
        .await
        .map(|repaired| match repaired {
            Repaired::Changed(msg) | Repaired::NothingToRemove(msg) => msg,
        })
}

/// [`repair`], distinguishing an actual change from a card that is already in
/// order or gone so a reboot-pending flag is never set when nothing changed.
pub async fn repair_status(
    runner: &dyn CommandRunner,
    store: &DriverStore,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<Repaired, String> {
    let devices = runner.connected_devices().await?;
    let Some(card) = graphics_cards(&devices).find(|card| self::issue_id(card) == issue_id) else {
        return Ok(Repaired::NothingToRemove(
            "The graphics card is no longer connected, or Device Manager reports a problem for it now - nothing was changed."
                .to_string(),
        ));
    };
    let label = card.label();
    let key = driver_key(card);
    let values = read_key(runner, &key)
        .await
        .map_err(|e| format!("{e}. Nothing was changed."))?;
    let broken = broken_entries(store, &values);
    if broken.is_empty() {
        return Ok(Repaired::NothingToRemove(format!(
            "The OpenGL entries of {label} name files that are there by now - nothing was changed."
        )));
    }
    let mut changes = Vec::new();
    for entry in &broken {
        let replacement = match &entry.replacement {
            Ok(replacement) => replacement.as_str(),
            Err(why) => {
                return Err(format!(
                    "{} of {label} names {}, which does not exist. {why}. Install the graphics driver from {} again. Nothing was changed.",
                    entry.name,
                    entry.path,
                    provider(&values)
                ));
            }
        };
        changes.push((entry, replacement));
    }

    if let Some(dir) = backups {
        let backup = RegBackupManager::with_dir(dir.to_path_buf());
        for (entry, _) in &changes {
            backup
                .export_value_with(
                    runner,
                    &key,
                    entry.name,
                    &format!(
                        "Before pointing {} of {label} at its own driver files",
                        entry.name
                    ),
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of {key}\\{} failed ({e}). Nothing was changed.",
                        entry.name
                    )
                })?;
        }
    }

    let mut set: Vec<&str> = Vec::new();
    for (entry, replacement) in &changes {
        let added = runner
            .run(
                "reg.exe",
                &[
                    "add",
                    &key,
                    "/v",
                    entry.name,
                    "/t",
                    &entry.kind,
                    "/d",
                    replacement,
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await;
        let failed = match added {
            Ok(out) if out.success => None,
            Ok(out) => Some(format!(
                "exit code {:?}: {}",
                out.exit_code,
                out.stderr.trim()
            )),
            Err(e) => Some(e),
        };
        if let Some(why) = failed {
            return Err(format!(
                "Could not set {key}\\{} ({why}). {}",
                entry.name,
                if set.is_empty() {
                    "Nothing was changed.".to_string()
                } else {
                    format!("{} is set already.", set.join(" and "))
                }
            ));
        }
        set.push(entry.name);
    }

    for (entry, replacement) in &changes {
        let now = registry::query_value(runner, &key, entry.name)
            .await
            .map_err(|e| {
                format!(
                    "{key}\\{} was set but could not be read back: {e}",
                    entry.name
                )
            })?;
        match now {
            Some(value) if value.kind == entry.kind && value.data == *replacement => {
                if !store.is_file(replacement) {
                    return Err(format!(
                        "{key}\\{} names {replacement} now, but that file is gone.",
                        entry.name
                    ));
                }
            }
            other => {
                return Err(format!(
                    "{key}\\{} was set to {replacement} but reads {}.",
                    entry.name,
                    other.map_or("nothing".to_string(), |value| format!(
                        "{} {}",
                        value.kind, value.data
                    ))
                ));
            }
        }
    }

    let named: Vec<String> = changes
        .iter()
        .map(|(entry, replacement)| format!("{} {replacement}", entry.name))
        .collect();
    Ok(Repaired::Changed(format!(
        "The OpenGL entries of {label} name its own driver files again: {}. Restart Windows, then start the OpenGL programs again.{}",
        named.join(", "),
        if backups.is_some() {
            " The old entries are in the registry backups."
        } else {
            ""
        }
    )))
}

/// The development PC's graphics card, its driver key as `reg` printed it,
/// and a driver store to go with it, for this module's tests and the devices
/// check's.
#[cfg(test)]
pub(crate) mod test_support {
    use super::DriverStore;
    use crate::safety::reg_backup::test_support::{DISPLAY_EXPORT, DISPLAY_KEY, with_path};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use crate::utils::pnp::PnpDevice;
    use std::path::PathBuf;

    /// `reg query` of the card's driver key on Windows 11, and of its two
    /// OpenGL entries on their own.
    const KEY_QUERY: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_display_driver_key.bin");
    pub const ICD_QUERY: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_display_opengl_driver_name.bin");
    pub const ICD_WOW_QUERY: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_display_opengl_driver_name_wow.bin");

    pub const KEY: &str = DISPLAY_KEY;
    pub const STORE: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository";
    /// The folder of the card's driver package that holds its drivers.
    const OWN: &str = r"u0203304.inf_amd64_a6e5a337568ce3f0\B026373";
    /// AMD's OpenGL package, which `OpenGLVendorName` names.
    const OPENGL_PACKAGE: &str = "amdogl.inf_amd64_0c58af8f08364541";
    /// The OpenGL drivers, 64-bit and 32-bit.
    pub const ICD: &str = "atig6pxx.dll";
    pub const ICD_WOW: &str = "atiglpxx.dll";

    /// `name` in the card's own folder, as the registry holds it.
    pub fn own(name: &str) -> String {
        format!(r"{STORE}\{OWN}\{name}")
    }

    /// `name` in AMD's OpenGL package, which does not hold it.
    pub fn in_opengl_package(name: &str) -> String {
        format!(r"{STORE}\{OPENGL_PACKAGE}\{name}")
    }

    /// The card as SetupAPI lists it.
    pub fn card() -> PnpDevice {
        PnpDevice {
            problem: 0,
            class: "Display".to_string(),
            instance_id: r"PCI\VEN_1002&DEV_747E&SUBSYS_24141458&REV_FF\6&3AF519&0&00000009"
                .to_string(),
            name: "AMD Radeon RX 7700 XT".to_string(),
            service: "amduw23g-203304-e29338d6".to_string(),
            driver: r"{4d36e968-e325-11ce-bfc1-08002be10318}\0000".to_string(),
        }
    }

    /// `text`, captured, with the entries naming the drivers `away` pointed
    /// into AMD's OpenGL package, as on the PC the check was written for:
    /// **constructed**.
    pub fn pointed_away(text: &str, away: &[&str]) -> String {
        away.iter().fold(text.to_string(), |text, name| {
            assert!(text.matches(&own(name)).count() <= 1, "{name}");
            text.replace(&own(name), &in_opengl_package(name))
        })
    }

    /// The key as `reg query` printed it, the drivers `away` pointed away.
    pub fn key_query(away: &[&str]) -> String {
        pointed_away(&decode_output(KEY_QUERY), away)
    }

    /// The PC with the card, `reg query` answering for its key with the
    /// drivers `away` pointed away.
    pub fn pc(away: &[&str]) -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.set_devices(vec![card()]);
        answer_for_the_key(&mock, away);
        mock
    }

    /// `reg query` of the key and of its two entries. `/v OpenGLDriverName`
    /// is part of `/v OpenGLDriverNameWow`, and the key of both, so the
    /// longer ones come first.
    pub fn answer_for_the_key(mock: &MockCommandRunner, away: &[&str]) {
        mock.add_response(
            format!("query {KEY} /v OpenGLDriverNameWow"),
            CmdOutput::ok(pointed_away(&decode_output(ICD_WOW_QUERY), away)),
        );
        mock.add_response(
            format!("query {KEY} /v OpenGLDriverName"),
            CmdOutput::ok(pointed_away(&decode_output(ICD_QUERY), away)),
        );
        mock.add_response(format!("query {KEY}"), CmdOutput::ok(key_query(away)));
    }

    /// `reg export` of the key as it is with the drivers `away` pointed away.
    pub fn export(away: &[&str]) -> Vec<u8> {
        let mut export = DISPLAY_EXPORT.to_vec();
        for (name, value) in [(ICD, "OpenGLDriverName"), (ICD_WOW, "OpenGLDriverNameWow")] {
            if away.contains(&name) {
                export = with_path(&export, value, &in_opengl_package(name));
            }
        }
        export
    }

    /// The PC with both entries pointed away, which takes `reg export` and
    /// `reg add` and afterwards reads the entries as captured; `first` are
    /// answers that come before those.
    pub fn repairable(first: &[(&str, CmdOutput)]) -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.set_devices(vec![card()]);
        for (pattern, answer) in first {
            mock.add_response(*pattern, answer.clone());
        }
        mock.add_response_after(
            "/v OpenGLDriverNameWow /t",
            format!("query {KEY} /v OpenGLDriverNameWow"),
            CmdOutput::ok(decode_output(ICD_WOW_QUERY)),
        );
        mock.add_response_after(
            "/v OpenGLDriverName /t",
            format!("query {KEY} /v OpenGLDriverName"),
            CmdOutput::ok(decode_output(ICD_QUERY)),
        );
        answer_for_the_key(&mock, &[ICD, ICD_WOW]);
        mock.add_written_file("reg.exe export", 2, export(&[ICD, ICD_WOW]));
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe add", CmdOutput::ok(""));
        mock
    }

    /// A temporary folder with a driver store in it, holding the files the
    /// captured key names in the card's own folder, and AMD's OpenGL package
    /// with its own file only. Registry backups go into it too.
    pub struct Store {
        dir: crate::utils::test_tmp::TempDir,
    }

    impl Store {
        pub fn new(label: &str) -> Self {
            let dir = crate::utils::test_tmp::TempDir::new(&format!("opengl_{label}"));
            let store = Self { dir };
            for name in [ICD, ICD_WOW, "atidx9loader64.dll", "atidx9loader32.dll"] {
                store.add(&format!(r"{OWN}\{name}"));
            }
            store.add(&format!(r"{OPENGL_PACKAGE}\atio6axx.dll"));
            store
        }

        /// `file`, a path below the driver store, on disk.
        fn file(&self, file: &str) -> PathBuf {
            file.split('\\')
                .fold(self.dir.join("FileRepository"), |path, part| {
                    path.join(part)
                })
        }

        pub fn add(&self, file: &str) {
            let path = self.file(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }

        /// Takes `name` out of the card's own folder.
        pub fn remove_own(&self, name: &str) {
            std::fs::remove_file(self.file(&format!(r"{OWN}\{name}"))).unwrap();
        }

        pub fn store(&self) -> DriverStore {
            DriverStore {
                registered: STORE.to_string(),
                on_disk: self.dir.join("FileRepository"),
            }
        }

        pub fn backups(&self) -> PathBuf {
            self.dir.join("backups")
        }
    }
}

#[cfg(test)]
#[path = "opengl_driver_tests.rs"]
mod tests;
