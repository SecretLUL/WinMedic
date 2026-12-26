//! Offline registry hive mounting (`reg load`) and drop/cancel-safe teardown (`reg unload`).

use super::target::strip_verbatim_prefix;
use crate::utils::cmd::{CmdOutput, CommandRunner};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const REG_HIVE_TIMEOUT: Duration = Duration::from_secs(30);
static HIVE_MOUNT_SEQ: AtomicU64 = AtomicU64::new(1);
static ACTIVE_LIVE_HIVES: Mutex<Vec<String>> = Mutex::new(Vec::new());
static PENDING_COUNT: AtomicUsize = AtomicUsize::new(0);
static PENDING_DRAINED: tokio::sync::Notify = tokio::sync::Notify::const_new();

struct PendingPermit;
impl Drop for PendingPermit {
    fn drop(&mut self) {
        if PENDING_COUNT.fetch_sub(1, Ordering::AcqRel) == 1 {
            PENDING_DRAINED.notify_waiters();
        }
    }
}

/// Wait up to `limit` for Drop-spawned `reg unload` tasks to complete.
pub async fn flush_pending_unloads(limit: Duration) {
    if PENDING_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let _ = tokio::time::timeout(limit, async {
        loop {
            let n = PENDING_DRAINED.notified();
            tokio::pin!(n);
            // Register waiter before loading counter so a 1->0 notify cannot be missed.
            n.as_mut().enable();
            if PENDING_COUNT.load(Ordering::Acquire) == 0 {
                return;
            }
            n.await;
        }
    })
    .await;
}

/// Synchronously unload any live offline hives still registered in this process.
pub fn unload_all_live_hives_sync() {
    let keys = std::mem::take(&mut *ACTIVE_LIVE_HIVES.lock().unwrap_or_else(|p| p.into_inner()));
    for k in keys {
        unload_live_key_sync(&k);
    }
}

fn track_live_hive(key: &str, add: bool) {
    let mut active = ACTIVE_LIVE_HIVES.lock().unwrap_or_else(|p| p.into_inner());
    if add {
        if !active.iter().any(|k| k == key) {
            active.push(key.to_string());
        }
    } else {
        active.retain(|k| k != key);
    }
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
        cmd.creation_flags(0x0800_0000);
    }
    let _ = cmd.status();
}

async fn run_unload_retry(
    runner: &dyn CommandRunner,
    key: &str,
    max: usize,
) -> Result<CmdOutput, String> {
    let mut last = Err("no unload attempt".into());
    for i in 0..max {
        if i > 0 {
            tokio::time::sleep(Duration::from_millis(50 * (1 << (i - 1)))).await;
        }
        let res = runner
            .run("reg.exe", &["unload", key], REG_HIVE_TIMEOUT)
            .await;
        let ok = matches!(&res, Ok(o) if o.success);
        last = res.map_err(Into::into);
        if ok {
            break;
        }
    }
    last
}

/// RAII guard for a temporarily mounted offline hive (`reg load HKLM\WinMedicOffline_*`).
pub struct MountedHiveGuard {
    runner: Arc<dyn CommandRunner>,
    mount_key: String,
    loaded: bool,
    allow_sync_fallback: bool,
}

impl MountedHiveGuard {
    pub async fn load(
        runner: Arc<dyn CommandRunner>,
        label: &str,
        hive_path: &Path,
        allow_sync_fallback: bool,
    ) -> Result<Self, String> {
        let seq = HIVE_MOUNT_SEQ.fetch_add(1, Ordering::Relaxed);
        let key = format!(
            r"HKLM\WinMedicOffline_{}_{}_{}",
            std::process::id(),
            seq,
            label
        );
        Self::load_at(runner, key, hive_path, allow_sync_fallback).await
    }

    pub(super) async fn load_at(
        runner: Arc<dyn CommandRunner>,
        mount_key: String,
        hive_path: &Path,
        allow_sync_fallback: bool,
    ) -> Result<Self, String> {
        let arg = strip_verbatim_prefix(&hive_path.to_string_lossy());
        // Arm before awaiting `reg load` so mid-await cancel still runs `reg unload`.
        if allow_sync_fallback {
            track_live_hive(&mount_key, true);
        }
        let mut guard = Self {
            runner,
            mount_key,
            loaded: true,
            allow_sync_fallback,
        };
        let res = guard
            .runner
            .run(
                "reg.exe",
                &["load", &guard.mount_key, &arg],
                REG_HIVE_TIMEOUT,
            )
            .await;
        if matches!(&res, Ok(o) if o.success) {
            return Ok(guard);
        }
        guard.loaded = false;
        if guard.allow_sync_fallback {
            track_live_hive(&guard.mount_key, false);
        }
        match res {
            Ok(o) => Err(format!(
                "reg load {} failed (exit code {:?}): {}",
                guard.mount_key,
                o.exit_code,
                super::cmd_detail(&o)
            )),
            Err(e) => Err(e.into()),
        }
    }

    pub fn mount_key(&self) -> &str {
        &self.mount_key
    }

    /// Explicitly unload now; stays armed across `.await` so abort still runs `Drop`.
    pub async fn unload(self) -> Result<(), String> {
        self.unload_inner(false).await
    }
    pub(super) async fn unload_after_cancel(self) -> Result<(), String> {
        self.unload_inner(true).await
    }

    async fn unload_inner(mut self, retry: bool) -> Result<(), String> {
        if !self.loaded {
            return Ok(());
        }
        let out = run_unload_retry(
            &*self.runner,
            &self.mount_key,
            if retry && self.allow_sync_fallback {
                4
            } else {
                1
            },
        )
        .await?;
        self.loaded = false;
        if !out.success {
            return Err(format!(
                "reg unload {} failed (exit code {:?}): {}",
                self.mount_key,
                out.exit_code,
                super::cmd_detail(&out)
            ));
        }
        if self.allow_sync_fallback {
            track_live_hive(&self.mount_key, false);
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
        let (key, sync, runner) = (
            self.mount_key.clone(),
            self.allow_sync_fallback,
            self.runner.clone(),
        );
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            // Increment before spawning so concurrent `flush_pending_unloads` observes it.
            PENDING_COUNT.fetch_add(1, Ordering::AcqRel);
            h.spawn(async move {
                let _p = PendingPermit;
                if matches!(run_unload_retry(&*runner, &key, if sync { 4 } else { 1 }).await, Ok(o) if o.success) && sync {
                    track_live_hive(&key, false);
                }
            });
        } else if sync {
            unload_live_key_sync(&key);
            track_live_hive(&key, false);
        }
    }
}
