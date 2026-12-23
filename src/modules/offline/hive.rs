//! Offline registry hive mounting (`reg load`) and guaranteed RAII / drop /
//! cancellation-safe teardown (`reg unload`).

use super::target::strip_verbatim_prefix;
use crate::utils::cmd::CommandRunner;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const REG_HIVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Monotonic sequence number for unique temporary `HKLM\WinMedicOffline_*` mount keys.
static HIVE_MOUNT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Active live hive mount keys currently loaded on this OS (never populated by
/// mock/unit-test runners), used as a last-resort safety list for synchronous
/// cleanup.
static ACTIVE_LIVE_HIVES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Tracks background `reg unload` tasks spawned by [`MountedHiveGuard::drop`]
/// when a future is cancelled or unwound before explicit async unload completes.
///
/// Uses an atomic in-flight counter plus [`tokio::sync::Notify`] instead of a
/// drained `Vec<JoinHandle<()>>` so concurrent callers of
/// [`flush_pending_unloads`] all wait until every in-flight unload finishes,
/// newly dropped guards are counted before `tokio::spawn` executes, and a
/// timed-out flush never loses track of still-running unloads.
struct PendingHiveUnloads {
    in_flight: AtomicUsize,
    drained: tokio::sync::Notify,
}

impl PendingHiveUnloads {
    const fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            drained: tokio::sync::Notify::const_new(),
        }
    }

    fn acquire(&self) -> PendingUnloadPermit {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        PendingUnloadPermit
    }

    async fn wait_all(&self) {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            // Register as a waiter BEFORE checking `in_flight` so a concurrent
            // `1 -> 0` transition + `notify_waiters()` cannot be missed.
            notified.as_mut().enable();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct PendingUnloadPermit;

impl Drop for PendingUnloadPermit {
    fn drop(&mut self) {
        if PENDING_HIVE_UNLOADS
            .in_flight
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            PENDING_HIVE_UNLOADS.drained.notify_waiters();
        }
    }
}

static PENDING_HIVE_UNLOADS: PendingHiveUnloads = PendingHiveUnloads::new();

/// Wait up to `limit` for any `reg unload` tasks spawned by dropped
/// [`MountedHiveGuard`] instances to complete.
///
/// Safe to call concurrently and after both offline scans and offline repairs.
/// For live OS runs, follow with [`unload_all_live_hives_sync`] so any unload
/// that timed out or failed asynchronously is still retried synchronously.
pub async fn flush_pending_unloads(limit: Duration) {
    if PENDING_HIVE_UNLOADS.in_flight.load(Ordering::Acquire) == 0 {
        return;
    }
    let _ = tokio::time::timeout(limit, PENDING_HIVE_UNLOADS.wait_all()).await;
}

/// Synchronously unload any live offline hives still registered in this
/// process. Safe no-op when no live hives are mounted (including all unit tests).
pub fn unload_all_live_hives_sync() {
    let keys = {
        let mut active = ACTIVE_LIVE_HIVES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *active)
    };
    for key in keys {
        unload_live_key_sync(&key);
    }
}

fn register_live_hive(mount_key: &str) {
    let mut active = ACTIVE_LIVE_HIVES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !active.iter().any(|k| k == mount_key) {
        active.push(mount_key.to_string());
    }
}

fn unregister_live_hive(mount_key: &str) {
    let mut active = ACTIVE_LIVE_HIVES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    active.retain(|k| k != mount_key);
}

fn unload_live_key_sync(mount_key: &str) {
    let Ok(reg_exe) = crate::utils::cmd::system_program("reg.exe") else {
        return;
    };
    let mut cmd = std::process::Command::new(reg_exe);
    cmd.args(["unload", mount_key])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.status();
}

/// RAII guard for a temporarily mounted offline registry hive
/// (`reg load HKLM\WinMedicOffline_<id> <hive_path>`).
///
/// Call [`Self::unload`] on normal completion or cancellation so the unload
/// runs inline and its errors can be observed. If the guard is dropped early
/// (for instance via panic unwinding or an aborted future), [`Drop`] schedules
/// `reg unload` through the [`CommandRunner`] (and, for live runs outside a
/// Tokio runtime, falls back to a synchronous `reg.exe unload`) so the offline
/// hive file is never left locked.
pub struct MountedHiveGuard {
    runner: Arc<dyn CommandRunner>,
    mount_key: String,
    loaded: bool,
    allow_sync_fallback: bool,
}

impl MountedHiveGuard {
    /// Load `hive_path` under a unique `HKLM\WinMedicOffline_<pid>_<seq>_<label>` key.
    pub async fn load(
        runner: Arc<dyn CommandRunner>,
        label: &str,
        hive_path: &Path,
        allow_sync_fallback: bool,
    ) -> Result<Self, String> {
        let seq = HIVE_MOUNT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mount_key = format!(
            r"HKLM\WinMedicOffline_{}_{}_{}",
            std::process::id(),
            seq,
            label
        );
        Self::load_at(runner, mount_key, hive_path, allow_sync_fallback).await
    }

    pub(super) async fn load_at(
        runner: Arc<dyn CommandRunner>,
        mount_key: String,
        hive_path: &Path,
        allow_sync_fallback: bool,
    ) -> Result<Self, String> {
        let hive_arg = strip_verbatim_prefix(&hive_path.to_string_lossy());

        // Arm the guard and register the live hive key *before* awaiting
        // `reg load`. `run_cmd` has a second `.await` (pipe draining) after
        // `reg.exe load` has already exited 0 and mounted the hive; cancelling
        // mid-await must still drop an armed guard and trigger `reg unload`.
        if allow_sync_fallback {
            register_live_hive(&mount_key);
        }
        let mut guard = Self {
            runner,
            mount_key,
            loaded: true,
            allow_sync_fallback,
        };

        let result = guard
            .runner
            .run(
                "reg.exe",
                &["load", &guard.mount_key, &hive_arg],
                REG_HIVE_TIMEOUT,
            )
            .await;

        match result {
            Ok(out) if out.success => Ok(guard),
            Ok(out) => {
                guard.loaded = false;
                if guard.allow_sync_fallback {
                    unregister_live_hive(&guard.mount_key);
                }
                let detail = out.stderr.trim();
                Err(format!(
                    "reg load {} failed (exit code {:?}): {}",
                    guard.mount_key,
                    out.exit_code,
                    if detail.is_empty() {
                        out.stdout.trim()
                    } else {
                        detail
                    }
                ))
            }
            Err(err) => {
                guard.loaded = false;
                if guard.allow_sync_fallback {
                    unregister_live_hive(&guard.mount_key);
                }
                Err(err)
            }
        }
    }

    /// Mounted registry key root (e.g. `HKLM\WinMedicOffline_1234_1_SYSTEM`).
    pub fn mount_key(&self) -> &str {
        &self.mount_key
    }

    /// Explicitly unload the temporary hive now.
    ///
    /// Keeps `self.loaded = true` and preserves live hive registration across
    /// the `.await` point so an abort mid-unload (e.g. `Ctrl+C` /
    /// `JoinSet::shutdown`) still runs [`Drop`] cleanup and leaves the key
    /// visible to [`unload_all_live_hives_sync`].
    pub async fn unload(self) -> Result<(), String> {
        self.unload_inner(false).await
    }

    /// Explicitly unload after cancelling an in-flight child command on this
    /// hive. On live OS runs, briefly retries if the just-terminated `reg.exe`
    /// is still closing its handle to the hive.
    pub(super) async fn unload_after_cancel(self) -> Result<(), String> {
        self.unload_inner(true).await
    }

    async fn unload_inner(mut self, retry_on_busy: bool) -> Result<(), String> {
        if !self.loaded {
            return Ok(());
        }
        let max_attempts = if retry_on_busy && self.allow_sync_fallback {
            4
        } else {
            1
        };
        let mut last_result = None;
        for attempt in 0..max_attempts {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50 * (1 << (attempt - 1)))).await;
            }
            let result = self
                .runner
                .run("reg.exe", &["unload", &self.mount_key], REG_HIVE_TIMEOUT)
                .await;
            let succeeded = matches!(&result, Ok(out) if out.success);
            last_result = Some(result);
            if succeeded {
                break;
            }
        }
        self.loaded = false;
        let out = last_result.expect("at least one unload attempt")?;
        if !out.success {
            let detail = out.stderr.trim();
            return Err(format!(
                "reg unload {} failed (exit code {:?}): {}",
                self.mount_key,
                out.exit_code,
                if detail.is_empty() {
                    out.stdout.trim()
                } else {
                    detail
                }
            ));
        }
        if self.allow_sync_fallback {
            unregister_live_hive(&self.mount_key);
        }
        Ok(())
    }
}

impl Drop for MountedHiveGuard {
    fn drop(&mut self) {
        if !self.loaded {
            return;
        }
        self.loaded = false;
        let mount_key = self.mount_key.clone();
        let allow_sync_fallback = self.allow_sync_fallback;
        let runner = self.runner.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // Acquire the tracking permit BEFORE spawning so any concurrent
            // `flush_pending_unloads` call immediately observes the in-flight
            // unload without a spawn-vs-register race.
            let permit = PENDING_HIVE_UNLOADS.acquire();
            handle.spawn(async move {
                let _permit = permit;
                let max_attempts = if allow_sync_fallback { 4 } else { 1 };
                for attempt in 0..max_attempts {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(50 * (1 << (attempt - 1)))).await;
                    }
                    if let Ok(out) = runner
                        .run("reg.exe", &["unload", &mount_key], REG_HIVE_TIMEOUT)
                        .await
                        && out.success
                    {
                        if allow_sync_fallback {
                            unregister_live_hive(&mount_key);
                        }
                        break;
                    }
                }
            });
        } else if allow_sync_fallback {
            unload_live_key_sync(&mount_key);
            unregister_live_hive(&mount_key);
        }
    }
}
