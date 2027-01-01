//! Detects graphics cards whose OpenGL driver registry entry points to a missing DriverStore file.

use crate::engine::issue::{BY_HAND, Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::Repaired;
use crate::utils::cmd::{CommandRunner, windows_root};
use crate::utils::pnp::{PnpDevice, slug};
use crate::utils::registry::{
    BackupSpec, RegData, RegKeyValues, RegValue, RegView, RegistryError, SafeRegistry, SetValueOp,
};
use std::path::{Path, PathBuf};

pub const ID_PREFIX: &str = "dev_opengl_";
pub(crate) const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
pub(crate) const CLASS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Class";
const ENTRIES: [(&str, &str); 2] = [
    ("OpenGLDriverName", "UserModeDriverName"),
    ("OpenGLDriverNameWow", "UserModeDriverNameWow"),
];

pub(crate) fn is_display_driver_key(driver: &str) -> bool {
    driver.split_once('\\').is_some_and(|(class, num)| {
        class.eq_ignore_ascii_case(DISPLAY_CLASS)
            && num.len() == 4
            && num.bytes().all(|b| b.is_ascii_digit())
    })
}

pub(crate) fn display_driver_key(card: &PnpDevice) -> String {
    format!(r"{CLASS_KEY}\{}", card.driver)
}

pub(crate) fn gpu_metadata_header(
    card: &PnpDevice,
    driver_key: &str,
    provider: &str,
    version: &str,
    inf_path: &str,
) -> String {
    let name = if card.name.is_empty() {
        "(no name)"
    } else {
        &card.name
    };
    format!(
        "Graphics card: {name}\nInstance ID: {}\nDriver: {provider} {version} ({inf_path})\nDriver key: {driver_key}",
        card.instance_id
    )
}

pub fn graphics_cards(devices: &[PnpDevice]) -> impl Iterator<Item = &PnpDevice> {
    devices
        .iter()
        .filter(|d| d.problem == 0 && is_display_driver_key(&d.driver))
}

pub fn issue_id(card: &PnpDevice) -> String {
    format!("{ID_PREFIX}{}", slug(&card.instance_id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverStore {
    pub registered: String,
    pub on_disk: PathBuf,
}

impl DriverStore {
    pub fn of_this_windows() -> Self {
        let on_disk = windows_root().join(r"System32\DriverStore\FileRepository");
        Self {
            registered: on_disk.to_string_lossy().into_owned(),
            on_disk,
        }
    }

    /// Maps an exact ASCII DriverStore path to disk; rejects `\0`, `?`, `/`, `%`, and malformed segments.
    fn on_disk(&self, path: &str) -> Option<PathBuf> {
        if !path.is_ascii() || path.contains(['?', '/', '%', '\0']) || path.contains(r"\0") {
            return None;
        }
        let below = path
            .get(..self.registered.len())
            .filter(|r| r.eq_ignore_ascii_case(&self.registered))
            .and_then(|_| path.get(self.registered.len()..))?
            .strip_prefix('\\')?;
        let parts: Vec<&str> = below.split('\\').collect();
        let valid = parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.trim() == *p && !p.ends_with('.') && !p.contains(':'));
        valid.then(|| {
            parts
                .iter()
                .fold(self.on_disk.clone(), |p, part| p.join(part))
        })
    }

    fn is_file(&self, path: &str) -> bool {
        self.on_disk(path).is_some_and(|f| f.is_file())
    }

    fn is_gone(&self, path: &str) -> bool {
        self.on_disk(path)
            .is_some_and(|f| matches!(f.try_exists(), Ok(false)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Broken {
    name: &'static str,
    kind: String,
    path: String,
    replacement: Result<String, String>,
}

async fn read_key(reg: &SafeRegistry, key: &str) -> Result<RegKeyValues, String> {
    reg.query_key_exact(key, RegView::Default)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{key} could not be read"))
}

fn text(value: &RegValue) -> Option<&RegValue> {
    matches!(value.kind.as_str(), "REG_SZ" | "REG_MULTI_SZ").then_some(value)
}

fn broken_entries(store: &DriverStore, values: &RegKeyValues) -> Vec<Broken> {
    ENTRIES
        .into_iter()
        .filter_map(|(name, direct3d)| {
            let value = values.value(name).and_then(text)?;
            store.is_gone(&value.data).then(|| Broken {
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

fn beside(
    store: &DriverStore,
    direct3d: Option<&RegValue>,
    entry: &str,
    path: &str,
) -> Result<String, String> {
    let folder = direct3d
        .and_then(|v| v.data.split(r"\0").next())
        .filter(|first| store.is_file(first))
        .and_then(|first| first.rsplit_once('\\'))
        .map(|(folder, _)| folder)
        .ok_or_else(|| format!("Its Direct3D driver ({entry}) is not a file in the driver store, so there is no folder to look in"))?;
    let name = path.rsplit_once('\\').map_or(path, |(_, n)| n);
    let replacement = format!(r"{folder}\{name}");
    if store.is_file(&replacement) {
        Ok(replacement)
    } else {
        Err(format!(
            "The folder of its Direct3D driver has no {name} either: {folder}"
        ))
    }
}

fn provider(values: &RegKeyValues) -> String {
    values
        .value("ProviderName")
        .map(|v| v.data.trim())
        .filter(|n| !n.is_empty())
        .unwrap_or("the graphics card's maker")
        .to_string()
}

pub async fn finding(
    reg: &SafeRegistry,
    store: &DriverStore,
    card: &PnpDevice,
    module_id: &str,
    backing_up: bool,
) -> Result<Option<Issue>, String> {
    let key = display_driver_key(card);
    let values = read_key(reg, &key).await?;
    let broken = broken_entries(store, &values);
    if broken.is_empty() {
        return Ok(None);
    }
    let val = |n| values.value(n).map_or("?", |v| v.data.as_str());
    let mut details = gpu_metadata_header(
        card,
        &key,
        val("ProviderName"),
        val("DriverVersion"),
        val("InfPath"),
    );
    for entry in &broken {
        let note = match &entry.replacement {
            Ok(file) => format!("Beside its Direct3D driver: {file}"),
            Err(why) => why.clone(),
        };
        details.push_str(&format!(
            "\n{} ({}): {} - does not exist\n  {note}",
            entry.name, entry.kind, entry.path
        ));
    }
    let has = |name| broken.iter().any(|e| e.name == name);
    let programs = match (has(ENTRIES[0].0), has(ENTRIES[1].0)) {
        (true, true) => "Games and programs that draw with OpenGL, Minecraft among them,",
        (true, false) => "64-bit games and programs that draw with OpenGL, Minecraft among them,",
        _ => "32-bit games and programs that draw with OpenGL",
    };
    let make_issue = |rec: String, steps| {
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
            rec,
            steps,
        )
        .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices)
        .with_fix_kind("dev_opengl")
    };
    let provider = provider(&values);
    let Some(replacements) = broken
        .iter()
        .map(|e| e.replacement.as_deref().ok())
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(Some(
            make_issue(
                format!("Install the graphics driver from {provider} again"),
                vec![format!("Download the current driver for {} from the website of {provider} and install it: that registers its OpenGL driver again.", card.label())],
            )
            .with_advice_only(),
        ));
    };
    let mut steps = Vec::new();
    if backing_up {
        steps.extend(
            broken
                .iter()
                .map(|e| format!("Back up {} of {key} to the registry backups", e.name)),
        );
    }
    steps.extend(broken.iter().zip(&replacements).map(|(e, r)| {
        format!(
            "reg add \"{key}\" /v {} /t {} /d \"{r}\" /f",
            e.name, e.kind
        )
    }));
    steps.push("Read the entries back and check that the files are there".to_string());
    steps.push(format!("{BY_HAND}Restart Windows"));
    Ok(Some(
        make_issue(
            "Point the OpenGL entries back at the card's own driver files, then restart Windows"
                .to_string(),
            steps,
        )
        .with_requires_reboot(true)
        .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
        .with_benefit(RepairBenefit::OpenGl)
        .with_pace(RepairPace::Quick),
    ))
}

pub async fn repair(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    store: &DriverStore,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<String, String> {
    repair_status(runner, reg, store, issue_id, backups)
        .await
        .map(|r| match r {
            Repaired::Changed(msg) | Repaired::NothingToRemove(msg) => msg,
        })
}

/// Distinguishes a real repair from a no-op so reboot flags are only set when entries changed.
pub async fn repair_status(
    runner: &dyn CommandRunner,
    reg: &SafeRegistry,
    store: &DriverStore,
    issue_id: &str,
    backups: Option<&Path>,
) -> Result<Repaired, String> {
    let devices = runner.connected_devices().await?;
    let Some(card) = graphics_cards(&devices).find(|c| self::issue_id(c) == issue_id) else {
        return Ok(Repaired::NothingToRemove(
            "The graphics card is no longer connected, or Device Manager reports a problem for it now - nothing was changed.".to_string(),
        ));
    };
    let (label, key) = (card.label(), display_driver_key(card));
    let values = read_key(reg, &key)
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
        match &entry.replacement {
            Ok(r) => changes.push((entry, r.as_str())),
            Err(why) => {
                return Err(format!(
                    "{} of {label} names {}, which does not exist. {why}. Install the graphics driver from {} again. Nothing was changed.",
                    entry.name,
                    entry.path,
                    provider(&values)
                ));
            }
        }
    }
    let safe = match backups {
        Some(dir) => reg
            .clone()
            .with_backup_dir(dir.to_path_buf())
            .with_auto_backup(true),
        None => reg.clone().with_auto_backup(false),
    };
    let backup_specs: Vec<BackupSpec> = changes
        .iter()
        .map(|(e, _)| {
            BackupSpec::value(
                &key,
                e.name,
                RegView::Default,
                format!(
                    "Before pointing {} of {label} at its own driver files",
                    e.name
                ),
            )
        })
        .collect();
    let ops: Vec<SetValueOp> = changes
        .iter()
        .map(|(e, r)| {
            let data = if e.kind.eq_ignore_ascii_case("REG_MULTI_SZ") {
                RegData::MultiSz(vec![(*r).to_string()])
            } else {
                RegData::Sz((*r).to_string())
            };
            SetValueOp::named(&key, e.name, data, RegView::Default)
        })
        .collect();
    safe.set_values_verified(&ops, &backup_specs)
        .await
        .map_err(|e| match e {
            RegistryError::WriteFailed { key, value, reason } => {
                let failed = value.as_deref().unwrap_or("");
                let already: Vec<&str> = changes
                    .iter()
                    .take_while(|(e, _)| !e.name.eq_ignore_ascii_case(failed))
                    .map(|(e, _)| e.name)
                    .collect();
                if already.is_empty() {
                    format!("Could not set {key}\\{failed}: {reason}")
                } else {
                    format!(
                        "Could not set {key}\\{failed}: {reason}. {} is set already.",
                        already.join(", ")
                    )
                }
            }
            other => other.to_string(),
        })?;
    for (entry, replacement) in &changes {
        if !store.is_file(replacement) {
            return Err(format!(
                "{key}\\{} names {replacement} now, but that file is gone.",
                entry.name
            ));
        }
    }
    let named: Vec<String> = changes
        .iter()
        .map(|(e, r)| format!("{} {r}", e.name))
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

#[cfg(test)]
pub(crate) mod test_support {
    use super::DriverStore;
    use crate::safety::reg_backup::test_support::{DISPLAY_EXPORT, DISPLAY_KEY, with_path};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use crate::utils::pnp::PnpDevice;
    use std::path::PathBuf;

    const KEY_QUERY: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_display_driver_key.bin");
    pub const ICD_QUERY: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_display_opengl_driver_name.bin");
    pub const ICD_WOW_QUERY: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_display_opengl_driver_name_wow.bin");

    pub const KEY: &str = DISPLAY_KEY;
    pub const STORE: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository";
    const OWN: &str = r"u0203304.inf_amd64_a6e5a337568ce3f0\B026373";
    const OPENGL_PACKAGE: &str = "amdogl.inf_amd64_0c58af8f08364541";
    pub const ICD: &str = "atig6pxx.dll";
    pub const ICD_WOW: &str = "atiglpxx.dll";

    pub fn own(name: &str) -> String {
        format!(r"{STORE}\{OWN}\{name}")
    }
    pub fn in_opengl_package(name: &str) -> String {
        format!(r"{STORE}\{OPENGL_PACKAGE}\{name}")
    }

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

    pub fn pointed_away(text: &str, away: &[&str]) -> String {
        away.iter().fold(text.to_string(), |text, name| {
            assert!(text.matches(&own(name)).count() <= 1, "{name}");
            text.replace(&own(name), &in_opengl_package(name))
        })
    }

    pub fn key_query(away: &[&str]) -> String {
        pointed_away(&decode_output(KEY_QUERY), away)
    }

    pub fn pc(away: &[&str]) -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.set_devices(vec![card()]);
        answer_for_the_key(&mock, away);
        mock
    }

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

    pub fn export(away: &[&str]) -> Vec<u8> {
        let mut export = DISPLAY_EXPORT.to_vec();
        for (name, value) in [(ICD, "OpenGLDriverName"), (ICD_WOW, "OpenGLDriverNameWow")] {
            if away.contains(&name) {
                export = with_path(&export, value, &in_opengl_package(name));
            }
        }
        export
    }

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

    pub struct Store {
        dir: crate::utils::test_tmp::TempDir,
    }

    impl Store {
        pub fn new(label: &str) -> Self {
            let store = Self {
                dir: crate::utils::test_tmp::TempDir::new(&format!("opengl_{label}")),
            };
            for name in [ICD, ICD_WOW, "atidx9loader64.dll", "atidx9loader32.dll"] {
                store.add(&format!(r"{OWN}\{name}"));
            }
            store.add(&format!(r"{OPENGL_PACKAGE}\atio6axx.dll"));
            store
        }

        fn file(&self, file: &str) -> PathBuf {
            file.split('\\')
                .fold(self.dir.join("FileRepository"), |p, part| p.join(part))
        }

        pub fn add(&self, file: &str) {
            let path = self.file(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }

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
