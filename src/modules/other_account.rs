//! WinMedic running as another account than the one signed in (#423).
//!
//! A standard user who types an administrator's password gets a WinMedic that
//! runs as that administrator: `HKCU` and the profile folders are the
//! administrator's, not those of the person at the PC. Here the per-user parts
//! of the checks are taken out, and each check says what it left out.

use super::{DiagnosticModule, FixProgress, ModuleProgress, Repaired};
use crate::engine::issue::Issue;
use crate::utils::registry::{
    RegData, RegKeyValues, RegValue, RegView, RegistryStore, ValueTarget,
};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

const REFUSED: &str = "WinMedic runs as a different account than the one signed in, so this would change the wrong account. Nothing was changed.";

/// What one check leaves out.
struct PerUser {
    module_id: &'static str,
    /// Completes "..., so {parts} were not checked."
    parts: &'static str,
    /// The IDs (or their prefixes) of findings that are only about the
    /// account. A saved scan can still hold one from another session.
    findings: &'static [&'static str],
}

const PER_USER: [PerUser; 6] = [
    PerUser {
        module_id: "network",
        parts: "the proxy settings of the signed-in user",
        findings: &["net_proxy_active", "net_autoconfig_url"],
    },
    PerUser {
        module_id: "registry_startup",
        parts: "the autostart entries of the signed-in user",
        findings: &["reg_orphaned_hkcu_"],
    },
    PerUser {
        module_id: "shell_folders",
        parts: "the personal folders of the signed-in user",
        findings: &["shell_folder_"],
    },
    PerUser {
        module_id: "tweaks",
        parts: "the policies and file associations of the signed-in user",
        findings: &["tweak_file_assoc_lnk_userchoice"],
    },
    PerUser {
        module_id: "system_cleaner",
        parts: "the browser caches, other caches and Recycle Bin of the signed-in user",
        findings: &[
            "sys_clean_browser_cache",
            "sys_clean_shader_certs",
            "sys_clean_recycle_bin",
        ],
    },
    PerUser {
        module_id: "storage",
        parts: "the temp folder and icon cache of the signed-in user",
        findings: &["storage_icon_cache_bloated"],
    },
];

/// Wrap every check that has a per-user part; the others stay as they are.
pub(super) fn leaving_out_the_account(
    modules: Vec<Arc<dyn DiagnosticModule>>,
) -> Vec<Arc<dyn DiagnosticModule>> {
    modules
        .into_iter()
        .map(|inner| -> Arc<dyn DiagnosticModule> {
            match PER_USER.iter().find(|p| p.module_id == inner.id()) {
                Some(per_user) => Arc::new(MachineOnly { inner, per_user }),
                None => inner,
            }
        })
        .collect()
}

/// A check without its per-user part: says so, and refuses the repairs of it.
struct MachineOnly {
    inner: Arc<dyn DiagnosticModule>,
    per_user: &'static PerUser,
}

impl MachineOnly {
    fn refuses(&self, issue_id: &str) -> bool {
        self.per_user
            .findings
            .iter()
            .any(|id| issue_id.starts_with(id))
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for MachineOnly {
    fn id(&self) -> &'static str {
        self.inner.id()
    }

    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn description(&self) -> &'static str {
        self.inner.description()
    }

    fn icon(&self) -> &'static str {
        self.inner.icon()
    }

    fn scan_weight(&self) -> u32 {
        self.inner.scan_weight()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        self.inner.scan(progress_tx).await
    }

    fn not_checked(&self) -> Vec<String> {
        let mut notes = self.inner.not_checked();
        notes.push(format!(
            "WinMedic runs as a different account than the one signed in, so {} were not checked.",
            self.per_user.parts
        ));
        notes
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        if self.refuses(issue_id) {
            return Err(REFUSED.to_string());
        }
        self.inner.fix(issue_id, progress_tx).await
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        if self.refuses(issue_id) {
            return Err(REFUSED.to_string());
        }
        self.inner.repair(issue_id, progress_tx).await
    }

    async fn repair_cancellable(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Option<Result<Repaired, String>> {
        if self.refuses(issue_id) {
            return Some(Err(REFUSED.to_string()));
        }
        self.inner
            .repair_cancellable(issue_id, progress_tx, cancel)
            .await
    }
}

/// A registry whose `HKCU` reads as empty and cannot be changed.
///
/// Empty rather than an error: a check that reads the same setting from
/// `HKLM` and `HKCU` would give up on both. That the account's half is
/// missing is said by [`MachineOnly`].
pub(super) struct WithoutHkcu(pub(super) Arc<dyn RegistryStore>);

fn is_hkcu(key: &str) -> bool {
    let hive = key.split('\\').next().unwrap_or_default();
    hive.eq_ignore_ascii_case("HKCU") || hive.eq_ignore_ascii_case("HKEY_CURRENT_USER")
}

fn writable(key: &str) -> Result<(), String> {
    if is_hkcu(key) {
        return Err(REFUSED.to_string());
    }
    Ok(())
}

#[async_trait::async_trait]
impl RegistryStore for WithoutHkcu {
    async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, String> {
        if is_hkcu(key) {
            return Ok(None);
        }
        self.0.query_key(key, view, recursive).await
    }

    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String> {
        if is_hkcu(key) {
            return Ok(None);
        }
        self.0.read_value(key, target, view).await
    }

    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String> {
        if is_hkcu(key) {
            return Ok(None);
        }
        self.0.read_default_value_state(key, view).await
    }

    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String> {
        if is_hkcu(key) {
            return Ok(Vec::new());
        }
        self.0.read_string_values(key, view).await
    }

    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String> {
        writable(key)?;
        self.0.set_value(key, target, data, view).await
    }

    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String> {
        writable(key)?;
        self.0.delete_value(key, target, view).await
    }

    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String> {
        writable(key)?;
        self.0.delete_key(key, view).await
    }

    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String> {
        writable(key)?;
        self.0.export_key_to_file(key, dest_file, view).await
    }

    /// Still answers for both hives: it only names the CLSIDs of a DLL
    /// Explorer already crashed in, and those are blocked under `HKLM`.
    async fn find_clsid_inproc_servers(
        &self,
        dll_name: &str,
    ) -> Result<Vec<(String, String)>, String> {
        self.0.find_clsid_inproc_servers(dll_name).await
    }

    fn is_live_host(&self) -> bool {
        self.0.is_live_host()
    }

    fn supports_direct_api(&self) -> bool {
        self.0.supports_direct_api()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::ModuleConfig;
    use crate::modules::registry_startup::RegistryStartupModule;
    use crate::utils::cmd::MockCommandRunner;
    use crate::utils::registry::InMemoryRegistryStore;

    /// The administrator's own Run entry is neither reported nor deleted, and
    /// the entry for every account still is.
    #[tokio::test]
    async fn only_the_machines_half_is_scanned_and_repaired() {
        const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
        let tmp = crate::utils::test_tmp::TempDir::new("other_account");
        let store = Arc::new(InMemoryRegistryStore::new());
        for hive in ["HKCU", "HKLM"] {
            store
                .set_value(
                    &format!(r"{hive}\{RUN}"),
                    ValueTarget::Named("Gone"),
                    &RegData::Sz(r"C:\winmedic-no-such-folder\gone.exe".into()),
                    RegView::Default,
                )
                .await
                .unwrap();
        }
        let build = |registry: Arc<dyn RegistryStore>| -> Arc<dyn DiagnosticModule> {
            Arc::new(
                RegistryStartupModule::with_runner(
                    ModuleConfig::default(),
                    Arc::new(MockCommandRunner::new()),
                )
                .with_registry(registry)
                .with_drive_type(Arc::new(|_| 3))
                .with_backup_dir(tmp.path().to_path_buf()),
            )
        };
        let own = build(store.clone()).scan(None).await.unwrap();
        let hkcu = own
            .iter()
            .find(|i| i.id.starts_with("reg_orphaned_hkcu_"))
            .expect("the same account sees both");

        let module = leaving_out_the_account(vec![build(Arc::new(WithoutHkcu(store.clone())))])
            .pop()
            .unwrap();
        let found = module.scan(None).await.unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].id.starts_with("reg_orphaned_hklm_"));
        assert_eq!(module.not_checked().len(), 1);

        // A finding of a saved scan must not count as repaired.
        assert!(module.repair(&hkcu.id, None).await.is_err());
        let cancel = tokio_util::sync::CancellationToken::new();
        let repaired = module.repair_cancellable(&hkcu.id, None, cancel).await;
        assert!(matches!(repaired, Some(Err(_))), "{repaired:?}");
    }

    #[tokio::test]
    async fn hkcu_cannot_be_changed_under_any_spelling() {
        let store = Arc::new(InMemoryRegistryStore::new());
        let guarded = WithoutHkcu(store.clone());
        for key in [r"HKCU\Software\X", r"hkey_current_user\Software\X"] {
            let (target, view) = (ValueTarget::Named("A"), RegView::Default);
            let data = RegData::Dword(1);
            store.set_value(key, target, &data, view).await.unwrap();

            let target = ValueTarget::Named("A");
            assert!(guarded.set_value(key, target, &data, view).await.is_err());
            let target = ValueTarget::Named("A");
            assert!(guarded.delete_value(key, target, view).await.is_err());
            assert!(guarded.delete_key(key, view).await.is_err());
            assert!(guarded.query_key(key, view, true).await.unwrap().is_none());
            assert!(store.query_key(key, view, true).await.unwrap().is_some());
        }
    }

    /// Every per-user check is a registered one: a renamed module would
    /// silently go back to the wrong profile.
    #[test]
    fn every_per_user_check_exists() {
        let modules = crate::modules::get_all_modules_with_runner(
            &ModuleConfig::default(),
            Arc::new(MockCommandRunner::new()),
        );
        for per_user in &PER_USER {
            assert!(
                modules.iter().any(|m| m.id() == per_user.module_id),
                "{}",
                per_user.module_id
            );
        }
    }
}
