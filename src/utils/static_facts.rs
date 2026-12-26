//! Process-wide cache for immutable OS constants captured on the first cold scan.
//! Mutable state (services, policies, drivers, disk, network) must never be stored here.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

/// Immutable OS constants that cannot change without a reboot or OS reinstall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticSystemFacts {
    pub windows_build: Option<String>,
    pub current_build: Option<u32>,
    pub architecture: String,
    pub windows_root: PathBuf,
    pub logical_cpus: Option<usize>,
}

impl StaticSystemFacts {
    /// Inert placeholder for unit tests (zero registry or OS access).
    pub fn inert() -> Self {
        Self {
            windows_build: None,
            current_build: None,
            architecture: std::env::consts::ARCH.to_string(),
            windows_root: PathBuf::from(r"C:\Windows"),
            logical_cpus: None,
        }
    }

    /// True only when required OS build lookups succeeded; incomplete probes are never frozen.
    pub fn is_complete(&self) -> bool {
        self.windows_build.is_some() && self.current_build.is_some()
    }

    /// Collect truly immutable facts from the local Windows host.
    pub fn collect_os() -> Self {
        let (windows_build, current_build) = read_windows_version();
        Self {
            windows_build,
            current_build,
            architecture: std::env::consts::ARCH.to_string(),
            windows_root: crate::utils::cmd::windows_root(),
            logical_cpus: std::thread::available_parallelism().ok().map(|n| n.get()),
        }
    }
}

fn read_windows_version() -> (Option<String>, Option<u32>) {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
    else {
        return (None, None);
    };
    let text = |name: &str| key.get_value::<String, _>(name).unwrap_or_default();
    let release = Some(text("DisplayVersion"))
        .filter(|release| !release.is_empty())
        .unwrap_or_else(|| text("ReleaseId"));
    let product = text("ProductName");
    let build_str = text("CurrentBuild");
    let current_build = build_str.trim().parse::<u32>().ok();
    let ubr = key.get_value::<u32, _>("UBR").ok();
    let described = crate::utils::crash_log::describe_windows(&product, &release, &build_str, ubr);
    let windows_build = (!described.trim().is_empty()).then_some(described);
    (windows_build, current_build)
}

/// Thread-safe lazy holder for [`StaticSystemFacts`] (inert by default in tests).
#[derive(Clone)]
pub struct StaticFactsCache {
    slot: Arc<Mutex<Option<StaticSystemFacts>>>,
    probe: Option<Arc<dyn Fn() -> StaticSystemFacts + Send + Sync>>,
}

impl StaticFactsCache {
    pub fn inert() -> Self {
        Self {
            slot: Arc::new(Mutex::new(None)),
            probe: None,
        }
    }

    pub fn real() -> Self {
        Self::custom(StaticSystemFacts::collect_os)
    }

    pub fn custom<F>(probe: F) -> Self
    where
        F: Fn() -> StaticSystemFacts + Send + Sync + 'static,
    {
        Self {
            slot: Arc::new(Mutex::new(None)),
            probe: Some(Arc::new(probe)),
        }
    }

    pub fn is_live(&self) -> bool {
        self.probe.is_some()
    }

    pub fn is_populated(&self) -> bool {
        self.slot.lock().is_ok_and(|g| g.is_some())
    }

    /// Return cached immutable facts, probing once on the first cold call.
    /// Failed/incomplete probes are returned without caching so they can retry.
    pub fn get_or_init(&self) -> StaticSystemFacts {
        if let Ok(guard) = self.slot.lock()
            && let Some(ref facts) = *guard
        {
            return facts.clone();
        }
        let Some(ref probe) = self.probe else {
            return StaticSystemFacts::inert();
        };
        let facts = probe();
        if facts.is_complete()
            && let Ok(mut guard) = self.slot.lock()
        {
            return guard.get_or_insert_with(|| facts.clone()).clone();
        }
        facts
    }
}

/// Process-wide cache shared by `crash_log`, `DiagnosticEngine::new`, and live modules.
pub fn global_cache() -> StaticFactsCache {
    static GLOBAL: OnceLock<StaticFactsCache> = OnceLock::new();
    GLOBAL.get_or_init(StaticFactsCache::real).clone()
}

pub fn cached_windows_build() -> Option<String> {
    global_cache().get_or_init().windows_build
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sample_facts(build: u32) -> StaticSystemFacts {
        StaticSystemFacts {
            windows_build: Some(format!("Windows 11 Pro 25H2, build {build}.1")),
            current_build: Some(build),
            architecture: "x86_64".to_string(),
            windows_root: PathBuf::from(r"C:\Windows"),
            logical_cpus: Some(8),
        }
    }

    #[test]
    fn populates_once_and_reuses_cached_facts() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let cache = StaticFactsCache::custom(move || {
            let n = calls_ref.fetch_add(1, Ordering::SeqCst);
            sample_facts(26200 + n as u32)
        });

        assert!(cache.is_live());
        assert!(!cache.is_populated());

        let first = cache.get_or_init();
        let second = cache.get_or_init();
        assert!(cache.is_populated());
        assert_eq!(first, second);
        assert_eq!(first.current_build, Some(26200));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_or_incomplete_lookup_is_never_cached() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let cache = StaticFactsCache::custom(move || {
            let attempt = calls_ref.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                StaticSystemFacts::inert()
            } else {
                sample_facts(26200)
            }
        });

        let first = cache.get_or_init();
        assert!(!first.is_complete());
        assert!(!cache.is_populated());

        let second = cache.get_or_init();
        assert!(second.is_complete());
        assert_eq!(second.current_build, Some(26200));
        assert!(cache.is_populated());

        let third = cache.get_or_init();
        assert_eq!(third, second);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn inert_cache_never_marks_populated() {
        let cache = StaticFactsCache::inert();
        assert!(!cache.is_live());
        let facts = cache.get_or_init();
        assert!(!facts.is_complete());
        assert!(!cache.is_populated());
    }
}
