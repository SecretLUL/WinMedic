//! System `PATH` environment variable integrity check and repair.

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::utils::registry::{BackupSpec, RegData, RegValue, RegView, SafeRegistry};
use std::path::Path;

pub const ENV_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
pub const PATH_VALUE_NAME: &str = "Path";
pub const SYSTEM_PATH_ISSUE_ID: &str = "tweak_system_path_env";
pub const SYSTEM_PATH_NOT_CHECKED: &str = "System PATH environment variable was not checked: the Environment registry value could not be read.";
pub const CORE_SYSTEM_PATHS: &[&str] = &[
    r"%SystemRoot%\system32",
    r"%SystemRoot%",
    r"%SystemRoot%\System32\Wbem",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEnvFinding {
    pub value_missing: bool,
    pub wrong_type: bool,
    pub observed_kind: String,
    pub missing_core: Vec<&'static str>,
}

impl PathEnvFinding {
    pub fn has_issue(&self) -> bool {
        self.value_missing || self.wrong_type || !self.missing_core.is_empty()
    }
}

pub fn canonicalize_path_entry(entry: &str, windows_root: &Path) -> String {
    let t = entry.trim().trim_matches('"').trim();
    if t.is_empty() {
        return String::new();
    }
    let norm = t.replace('/', "\\");
    let root = windows_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    let exp = ["%SystemRoot%", "%windir%"]
        .iter()
        .find_map(|v| {
            let rest = norm.get(v.len()..)?;
            (norm[..v.len()].eq_ignore_ascii_case(v) && (rest.is_empty() || rest.starts_with('\\')))
                .then(|| format!("{root}{rest}"))
        })
        .unwrap_or(norm);
    (if exp.len() > 3 {
        exp.trim_end_matches('\\')
    } else {
        &exp
    })
    .to_lowercase()
}

/// Errors on non-string registry types so callers record `Unchecked` instead of overwriting them.
pub fn evaluate_path_value(value: Option<&RegValue>, win: &Path) -> Result<PathEnvFinding, String> {
    let Some(val) = value else {
        return Ok(PathEnvFinding {
            value_missing: true,
            wrong_type: false,
            observed_kind: String::new(),
            missing_core: CORE_SYSTEM_PATHS.to_vec(),
        });
    };
    let wrong_type = if val.kind.eq_ignore_ascii_case("REG_EXPAND_SZ") {
        false
    } else if val.kind.eq_ignore_ascii_case("REG_SZ") {
        true
    } else {
        return Err(format!(
            "System PATH has unexpected registry type '{}'",
            val.kind
        ));
    };
    let entries: Vec<_> = val
        .data
        .split(';')
        .map(|e| canonicalize_path_entry(e, win))
        .filter(|e| !e.is_empty())
        .collect();
    let missing_core = CORE_SYSTEM_PATHS
        .iter()
        .copied()
        .filter(|c| !entries.contains(&canonicalize_path_entry(c, win)))
        .collect();
    Ok(PathEnvFinding {
        value_missing: false,
        wrong_type,
        observed_kind: val.kind.clone(),
        missing_core,
    })
}

pub fn build_repaired_path(existing: &str, missing_core: &[&str]) -> String {
    if missing_core.is_empty() {
        return existing.into();
    }
    let add = missing_core.join(";");
    if existing.trim().is_empty() {
        add
    } else if existing.ends_with(';') {
        format!("{existing}{add}")
    } else {
        format!("{existing};{add}")
    }
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id == SYSTEM_PATH_ISSUE_ID
}

pub(crate) async fn scan(
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let value = match reg
        .read_value(ENV_KEY, PATH_VALUE_NAME, RegView::Default)
        .await
    {
        Ok(v) => v,
        Err(_) => {
            not_checked.push(SYSTEM_PATH_NOT_CHECKED);
            return vec![];
        }
    };
    let f = match evaluate_path_value(value.as_ref(), win) {
        Ok(f) => f,
        Err(_) => {
            not_checked.push(SYSTEM_PATH_NOT_CHECKED);
            return vec![];
        }
    };
    if !f.has_issue() {
        return vec![];
    }
    let title = if f.wrong_type && f.missing_core.is_empty() {
        "System PATH uses REG_SZ instead of REG_EXPAND_SZ"
    } else if !f.missing_core.is_empty() && !f.wrong_type && !f.value_missing {
        "System PATH is missing core Windows directories"
    } else {
        "System PATH environment variable is corrupted"
    };
    let mut details = vec![format!(
        "{ENV_KEY}\\{PATH_VALUE_NAME} ({})",
        if f.value_missing {
            "missing"
        } else {
            &f.observed_kind
        }
    )];
    if !f.missing_core.is_empty() {
        details.push(format!(
            "Missing core entries: {}",
            f.missing_core.join("; ")
        ));
    }
    if let Some(v) = &value {
        details.push(format!("Current value: {}", v.data));
    }
    let mut steps = Vec::new();
    if cfg.auto_backup_registry {
        steps.push(format!(
            "Back up {PATH_VALUE_NAME} ({ENV_KEY}) to the registry backups"
        ));
    }
    steps.push(format!(
        "Rewrite {ENV_KEY}\\{PATH_VALUE_NAME} as REG_EXPAND_SZ preserving existing entries{}",
        if f.missing_core.is_empty() {
            String::new()
        } else {
            format!(" and appending {}", f.missing_core.join(";"))
        }
    ));
    steps.push(
        "Read System PATH back and verify type REG_EXPAND_SZ and all core Windows entries".into(),
    );
    vec![super::tweak_issue(
        SYSTEM_PATH_ISSUE_ID, title, Severity::Warning, RiskScore::Medium,
        "Machine PATH is REG_SZ or missing core Windows folders, breaking %SystemRoot% expansion and CLI tools.",
        details.join("\n"),
        "Back up System PATH, restore REG_EXPAND_SZ, and append any missing core Windows directories", steps,
    ).with_repair_phase(RepairPhase::PoliciesAndServices).with_benefit(RepairBenefit::WindowsParts)]
}

pub(crate) async fn fix(
    reg: &SafeRegistry,
    cfg: &ModuleConfig,
    win: &Path,
) -> Result<String, String> {
    let cur = reg
        .read_value(ENV_KEY, PATH_VALUE_NAME, RegView::Default)
        .await
        .map_err(|e| e.to_string())?;
    let f = evaluate_path_value(cur.as_ref(), win)?;
    if !f.has_issue() {
        return Ok("System PATH is already REG_EXPAND_SZ with all core Windows directories - nothing to change.".into());
    }
    let new_path = build_repaired_path(
        cur.as_ref().map_or("", |v| v.data.as_str()),
        &f.missing_core,
    );
    reg.set_value_verified(
        ENV_KEY,
        PATH_VALUE_NAME,
        &RegData::ExpandSz(new_path),
        RegView::Default,
        Some(BackupSpec::value_or_key(
            ENV_KEY,
            PATH_VALUE_NAME,
            RegView::Default,
            "Before repairing System PATH environment variable",
        )),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "Repaired System PATH while preserving existing entries.{}",
        if cfg.auto_backup_registry {
            " A registry backup was taken first."
        } else {
            ""
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::{RegBackupManager, test_support::text_of};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::registry::InMemoryRegistryStore;
    use crate::utils::test_tmp::TempDir;
    use std::path::PathBuf;

    const REAL_PATH: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_env_path.bin");

    fn reg(s: &InMemoryRegistryStore, cfg: &ModuleConfig, d: Option<&Path>) -> SafeRegistry {
        super::super::test_reg(s, cfg.auto_backup_registry, d)
    }

    #[tokio::test]
    async fn evaluate_scan_fix_and_real_fixture() {
        let win = PathBuf::from(r"C:\Windows");
        for (kind, data, exp) in [
            (
                "REG_EXPAND_SZ",
                r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
                Some((false, vec![])),
            ),
            (
                "REG_SZ",
                r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem",
                Some((true, vec![])),
            ),
            ("REG_BINARY", "0102", None),
        ] {
            let v = RegValue {
                name: "Path".into(),
                kind: kind.into(),
                data: data.into(),
            };
            assert_eq!(
                evaluate_path_value(Some(&v), &win)
                    .ok()
                    .map(|f| (f.wrong_type, f.missing_core)),
                exp
            );
        }
        assert_eq!(
            build_repaired_path(r"C:\Bin;", &[r"%SystemRoot%"]),
            r"C:\Bin;%SystemRoot%"
        );

        let cfg = ModuleConfig::default();
        let real = InMemoryRegistryStore::new();
        real.load_reg_query(
            &decode_output_in(REAL_PATH, CodePage::of("reg.exe")),
            RegView::Default,
        );
        assert!(
            scan(&reg(&real, &cfg, None), &cfg, &win, &Unchecked::default())
                .await
                .is_empty()
        );

        let denied = InMemoryRegistryStore::new();
        denied.fail_reads_matching("Environment", "denied");
        let nc = Unchecked::default();
        assert!(
            scan(&reg(&denied, &cfg, None), &cfg, &win, &nc)
                .await
                .is_empty()
                && nc.notes() == vec![SYSTEM_PATH_NOT_CHECKED]
        );

        let dir = TempDir::new("path_fix");
        let bak = dir.path().join("bak");
        let s = InMemoryRegistryStore::new();
        s.insert_sz(ENV_KEY, "Path", r"C:\MyTools;%SystemRoot%\system32");
        s.insert_sz(ENV_KEY, "OS", "Windows_NT");
        let issues = scan(&reg(&s, &cfg, None), &cfg, &win, &Unchecked::default()).await;
        assert!(issues.len() == 1 && issues[0].id == SYSTEM_PATH_ISSUE_ID && issues[0].is_selected);
        fix(&reg(&s, &cfg, Some(&bak)), &cfg, &win).await.unwrap();
        assert_eq!(
            s.get_value_sync(ENV_KEY, "Path", RegView::Default),
            Some(RegData::ExpandSz(
                r"C:\MyTools;%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem".into()
            ))
        );
        let text = text_of(
            &std::fs::read(&RegBackupManager::with_dir(bak).list_backups()[0].file_path).unwrap(),
        );
        assert!(text.contains("\"Path\"=") && !text.contains("\"OS\"="));

        let stale = InMemoryRegistryStore::new();
        stale.insert_sz(ENV_KEY, "Path", r"%SystemRoot%\system32");
        stale.make_write_sticky(ENV_KEY, Some("Path"), RegView::Default);
        assert!(
            fix(
                &reg(
                    &stale,
                    &ModuleConfig {
                        auto_backup_registry: false,
                        ..cfg
                    },
                    None
                ),
                &cfg,
                &win
            )
            .await
            .is_err()
        );
    }
}
