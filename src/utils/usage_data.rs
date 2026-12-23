//! Anonymous usage data: what WinMedic sends after a scan or a repair when
//! the user said yes, and never otherwise.
//!
//! It is counts: which checks found something, which repairs failed. No
//! device, file or folder name is in it, no user or computer name, no text
//! of a finding, and no number that stays the same from one start to the
//! next.
//!
//! One function builds what goes out ([`Report::json`]). The sender and the
//! window's "Show what is sent" both read it, so what is shown is what is
//! sent.

use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::updater::CURL_NO_CONFIG;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::path::Path;
use std::time::Duration;

/// Where the reports go, and what the window says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receiver {
    /// Where the reports go and who sees the sender's IP address on the way,
    /// in the words the window shows under "Where it goes". It is a promise
    /// about servers WinMedic does not control from here: whoever changes
    /// the receiver, its proxy or its logs changes this text with it.
    pub where_it_goes: &'static str,
    /// The address the reports are posted to.
    pub url: &'static str,
    /// The key that names WinMedic to the receiver. It is in every copy of
    /// the program and so is not a secret.
    pub app_key: &'static str,
}

/// The receiver this build sends to: an Aptabase the maintainer hosts
/// himself, so that no analytics company sits in between.
///
/// With `None` nothing asks for usage data, Settings offers no switch for it
/// and nothing is sent, whatever config.json says.
///
/// The address is in every released copy, which goes on posting to it: it
/// must keep answering there. What `where_it_goes` promises is kept by the
/// server's own setup: its entry proxy hands the statistics no address and
/// writes no log, and the reverse proxy in front has both of its logs
/// switched off for this address.
pub const RECEIVER: Option<Receiver> = Some(Receiver {
    where_it_goes: "To the developer's own server in Germany, by way of Cloudflare. Like every \
                    server, both see your IP address. The developer's server does not write \
                    it down and does not pass it on to the statistics.",
    url: "https://winmedic-usage.ammarnashar.dev/api/v0/events",
    app_key: "A-SH-4549551502",
});

/// One report: its name and its numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    event: &'static str,
    props: Map<String, Value>,
}

/// Counts for a single diagnostic check in a repair run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckRepairCounts {
    pub repaired: u64,
    pub failed: u64,
    pub cancelled: u64,
}

/// Inputs for a completed [`Report::scan`].
///
/// Every check name here must come from WinMedic's own allowlist of compiled
/// module IDs (or `"other"`), never from PC-specific text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary<'a> {
    pub advanced: bool,
    pub seconds: u64,
    pub health: u8,
    pub found: &'a [&'a str],
    pub failed_checks: &'a [&'a str],
    pub not_checked: &'a [&'a str],
    pub slowest_check: Option<(&'a str, u64)>,
}

/// Inputs for a finished or cancelled [`Report::repair`].
///
/// Every check name, fix kind and failure reason must come from WinMedic's
/// static allowlists ([`fix_kind`], [`failure_reason_kind`]), never free text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepairSummary {
    pub advanced: bool,
    pub seconds: u64,
    pub selected: u64,
    pub remaining: u64,
    pub vss_seconds: Option<u64>,
    pub vss_failed: bool,
    pub by_check: BTreeMap<String, CheckRepairCounts>,
    pub slowest: Option<(String, &'static str, u64)>,
    pub failed_fix: Option<(&'static str, &'static str)>,
    pub cancelled_fix: Option<&'static str>,
}

/// Map a finding's id onto a static lowercase token from WinMedic's own source,
/// stripping any PC-specific suffix (device ID, task name, drive letter,
/// registry value name). Unknown or edited IDs become `"other"`.
pub fn fix_kind(issue_id: &str) -> &'static str {
    match issue_id {
        // system_cleaner
        "sys_clean_winsxs" => "sys_clean_winsxs",
        "sys_clean_delivery_optimization" => "sys_clean_delivery_optimization",
        "sys_clean_browser_cache" => "sys_clean_browser_cache",
        "sys_clean_setup_logs" => "sys_clean_setup_logs",
        "sys_clean_error_reporting" => "sys_clean_error_reporting",
        "sys_clean_shader_certs" => "sys_clean_shader_certs",
        "sys_clean_recycle_bin" => "sys_clean_recycle_bin",
        "sys_clean_system_temp" => "sys_clean_system_temp",
        "sys_clean_driver_store" => "sys_clean_driver_store",
        "sys_clean_windows_old" => "sys_clean_windows_old",
        // system_integrity
        "sys_dism_corrupt" => "sys_dism_corrupt",
        "sys_dism_unrepairable" => "sys_dism_unrepairable",
        "sys_sfc_corrupt" => "sys_sfc_corrupt",
        "sys_vss_disabled" => "sys_vss_disabled",
        "sys_winre_disabled" => "sys_winre_disabled",
        "sys_wmi_broken" => "sys_wmi_broken",
        "sys_appx_broken" => "sys_appx_broken",
        "sys_appx_offline" => "sys_appx_offline",
        // windows_updates
        "wu_reboot_pending" => "wu_reboot_pending",
        "wu_update_reset" => "wu_update_reset",
        "wu_failed_component_store" => "wu_failed_component_store",
        "wu_failed_disk_full" => "wu_failed_disk_full",
        "wu_failed_connection" => "wu_failed_connection",
        "wu_failed_clock" => "wu_failed_clock",
        "wu_failed_service" => "wu_failed_service",
        "wu_cache_bloat" => "wu_cache_bloat",
        // network
        "net_dns_failure" => "net_dns_failure",
        "net_offline_warning" => "net_offline_warning",
        "net_proxy_active" => "net_proxy_active",
        "net_winhttp_proxy_dead" => "net_winhttp_proxy_dead",
        "net_winsock_corrupt" => "net_winsock_corrupt",
        "net_autoconfig_url" => "net_autoconfig_url",
        "net_ncsi_probing_disabled" => "net_ncsi_probing_disabled",
        "net_tcp_autotuning_disabled" => "net_tcp_autotuning_disabled",
        "net_capi2_ctl_corrupt" => "net_capi2_ctl_corrupt",
        // devices
        "dev_print_queue_stuck" => "dev_print_queue_stuck",
        "dev_wu_drivers_excluded" => "dev_wu_drivers_excluded",
        // storage
        "storage_disk_errors" => "storage_disk_errors",
        "storage_dirty_bit" => "storage_dirty_bit",
        "storage_temp_bloat" => "storage_temp_bloat",
        "storage_icon_cache_bloated" => "storage_icon_cache_bloated",
        "storage_ssd_trim_disabled" => "storage_ssd_trim_disabled",
        "storage_vss_shadowstorage_low" => "storage_vss_shadowstorage_low",
        "storage_esp_low_space" => "storage_esp_low_space",
        "storage_winre_low_space" => "storage_winre_low_space",
        "storage_system_drive_low_space" => "storage_system_drive_low_space",
        // page_file
        "pagefile_disabled" => "pagefile_disabled",
        // tweaks
        "tweak_hosts_blocks_windows" => "tweak_hosts_blocks_windows",
        "tweak_svchost_split_threshold" => "tweak_svchost_split_threshold",
        "tweak_policy_wsus" => "tweak_policy_wsus",
        "tweak_policy_wu_blocked" => "tweak_policy_wu_blocked",
        "tweak_policy_no_auto_update" => "tweak_policy_no_auto_update",
        "tweak_policy_store_off" => "tweak_policy_store_off",
        "tweak_policy_wu_check_hidden" => "tweak_policy_wu_check_hidden",
        "tweak_policy_defender_off" => "tweak_policy_defender_off",
        "tweak_policy_disable_taskmgr" => "tweak_policy_disable_taskmgr",
        "tweak_policy_disable_regedit" => "tweak_policy_disable_regedit",
        "tweak_policy_disable_cmd" => "tweak_policy_disable_cmd",
        "tweak_policy_disable_root_auto_update" => "tweak_policy_disable_root_auto_update",
        "tweak_policy_app_privacy_mic" => "tweak_policy_app_privacy_mic",
        "tweak_policy_app_privacy_camera" => "tweak_policy_app_privacy_camera",
        "tweak_firewall_profiles_disabled" => "tweak_firewall_profiles_disabled",
        "tweak_firewall_block_all_outbound" => "tweak_firewall_block_all_outbound",
        "tweak_file_assoc_exefile_open" => "tweak_file_assoc_exefile_open",
        "tweak_file_assoc_lnk_userchoice" => "tweak_file_assoc_lnk_userchoice",
        "tweak_winlogon_shell" => "tweak_winlogon_shell",
        "tweak_winlogon_userinit" => "tweak_winlogon_userinit",
        "tweak_tls12_disabled" => "tweak_tls12_disabled",
        "tweak_uac_disabled" => "tweak_uac_disabled",
        "tweak_pol_machine_corrupt" => "tweak_pol_machine_corrupt",
        "tweak_pol_user_corrupt" => "tweak_pol_user_corrupt",
        "tweak_appinit_dlls" => "tweak_appinit_dlls",
        "tweak_appinit_dlls_wow64" => "tweak_appinit_dlls_wow64",
        "tweak_defender_broad_exclusions" => "tweak_defender_broad_exclusions",
        "tweak_hvci_incompatible_drivers" => "tweak_hvci_incompatible_drivers",
        "tweak_orphaned_av_registration" => "tweak_orphaned_av_registration",
        "tweak_secure_boot_ca_rollover" => "tweak_secure_boot_ca_rollover",
        "tweak_temp_user_profile" => "tweak_temp_user_profile",
        "tweak_msi_installer_lock" => "tweak_msi_installer_lock",
        "tweak_system_path_env" => "tweak_system_path_env",
        "tweak_hypervisor_launch_off" => "tweak_hypervisor_launch_off",
        // search_index
        "search_index_corrupt" => "search_index_corrupt",
        // clock_restart
        "clock_offset" => "clock_offset",
        "restart_overdue" => "restart_overdue",
        // crash_analysis
        "crash_stale_dumps" => "crash_stale_dumps",
        "crash_video_tdr" => "crash_video_tdr",
        "crash_memory_bugcheck" => "crash_memory_bugcheck",
        "crash_bugcheck_history" => "crash_bugcheck_history",
        "crash_unexpected_shutdown" => "crash_unexpected_shutdown",
        "crash_what_changed" => "crash_what_changed",
        "crash_cpu_ac_throttle_limit" => "crash_cpu_ac_throttle_limit",
        "crash_cpu_firmware_throttling" => "crash_cpu_firmware_throttling",
        "crash_gpu_tdr_resets" => "crash_gpu_tdr_resets",
        "crash_oom_virtual_memory" => "crash_oom_virtual_memory",
        // power_battery
        "power_battery_wear" => "power_battery_wear",
        "power_modern_standby_wake_loop" => "power_modern_standby_wake_loop",
        "power_sleep_requests_active" => "power_sleep_requests_active",
        // event_log & whea_logger
        "evt_memory_test_failed" => "evt_memory_test_failed",
        "whea_cpu_cache_error" => "whea_cpu_cache_error",
        "whea_pcie_bus_error" => "whea_pcie_bus_error",
        "whea_memory_error" => "whea_memory_error",
        "whea_storage_platform_error" => "whea_storage_platform_error",
        // Dynamic-suffix finding IDs: map strictly by built-in prefix.
        id if id.starts_with("sys_feature_rolled_back_") => "sys_feature_rolled_back",
        id if id.starts_with("wu_svc_disabled_") => "wu_svc_disabled",
        id if id.starts_with("net_no_dhcp_") => "net_no_dhcp",
        id if id.starts_with("net_adapter_disabled_") => "net_adapter_disabled",
        id if id.starts_with("net_static_dns_dead_") => "net_static_dns_dead",
        id if id.starts_with("net_nrpt_dead_") => "net_nrpt_dead",
        id if id.starts_with("net_stale_route_") => "net_stale_route",
        id if id.starts_with("dev_no_driver_") => "dev_no_driver",
        id if id.starts_with("dev_failed_") => "dev_failed",
        id if id.starts_with("dev_cannot_start_") => "dev_cannot_start",
        id if id.starts_with("dev_opengl_") => "dev_opengl",
        id if id.starts_with("dev_vulkan_orphan_") => "dev_vulkan_orphan",
        id if id.starts_with("dev_vulkan_driver_") => "dev_vulkan_driver",
        id if id.starts_with("audio_svc_stopped_") => "audio_svc_stopped",
        id if id.starts_with("shell_folder_") => "shell_folder",
        id if id.starts_with("sched_orphaned_") => "sched_orphaned",
        id if id.starts_with("sched_failing_") => "sched_failing",
        id if id.starts_with("sched_reenable_") => "sched_reenable",
        id if id.starts_with("reg_orphaned_hkcu_") => "reg_orphaned_hkcu",
        id if id.starts_with("reg_orphaned_hklm_") => "reg_orphaned_hklm",
        id if id.starts_with("storage_smart_warning_") => "storage_smart_warning",
        id if id.starts_with("storage_reliability_") => "storage_reliability",
        id if id.starts_with("storage_bitlocker_") => "storage_bitlocker",
        id if id.starts_with("audio_apo_crash_") => "audio_apo_crash",
        id if id.starts_with("pagefile_low_space_") => "pagefile_low_space",
        id if id.starts_with("pagefile_fixed_size_") => "pagefile_fixed_size",
        id if id.starts_with("tweak_svc_") => "tweak_svc",
        id if id.starts_with("tweak_dev_") => "tweak_dev",
        id if id.starts_with("tweak_chain_") => "tweak_chain",
        id if id.starts_with("tweak_driver_off_") => "tweak_driver_off",
        id if id.starts_with("tweak_bcd_") => "tweak_bcd",
        id if id.starts_with("tweak_ifeo_") => "tweak_ifeo",
        id if id.starts_with("tweak_system_acl_") => "tweak_system_acl",
        id if id.starts_with("crash_shellext_") => "crash_shellext",
        _ => "other",
    }
}

/// Classify a repair error message into a small, static category word.
/// The raw error text stays on the PC.
pub fn failure_reason_kind(error: &str) -> &'static str {
    if crate::utils::cmd::is_timeout(error) {
        return "timeout";
    }
    let lower = error.to_ascii_lowercase();
    if error.contains("os error 740") || error.contains("ELEVATION_REQUIRED") {
        "elevation_required"
    } else if error.contains("os error 5")
        || error.contains("ACCESS_DENIED")
        || lower.contains("access is denied")
        || lower.contains("access denied")
    {
        "access_denied"
    } else if lower.contains("all locked") || lower.contains("still in use") {
        "locked_files"
    } else if lower.contains("stopped unexpectedly") {
        "panic"
    } else if lower.contains("dism") {
        "dism_error"
    } else if lower.contains("sfc") {
        "sfc_error"
    } else if lower.contains("restore point") {
        "restore_point_missing"
    } else {
        "other"
    }
}

/// Easy or Advanced mode, as a report names it.
fn mode(advanced: bool) -> &'static str {
    if advanced { "advanced" } else { "easy" }
}

impl Report {
    /// A scan that ran to its end.
    ///
    /// `summary.found` is the check (the module's id, such as `network`) of
    /// every finding, `summary.failed_checks` the checks that could not run,
    /// `summary.not_checked` the checks that skipped a sub-check, and
    /// `summary.slowest_check` the check that took the longest.
    pub fn scan(summary: &ScanSummary<'_>) -> Self {
        let mut props = Map::new();
        props.insert("mode".into(), mode(summary.advanced).into());
        props.insert("seconds".into(), summary.seconds.into());
        props.insert("health".into(), summary.health.into());
        props.insert("findings".into(), summary.found.len().into());
        let mut by_check: BTreeMap<&str, u64> = BTreeMap::new();
        for check in summary.found {
            *by_check.entry(check).or_default() += 1;
        }
        for (check, count) in by_check {
            props.insert(format!("found_{check}"), count.into());
        }
        for check in summary.failed_checks {
            props.insert(format!("check_failed_{check}"), 1.into());
        }
        if !summary.not_checked.is_empty() {
            props.insert("not_checked".into(), summary.not_checked.len().into());
            let mut unchecked_by_check: BTreeMap<&str, u64> = BTreeMap::new();
            for check in summary.not_checked {
                *unchecked_by_check.entry(check).or_default() += 1;
            }
            for (check, count) in unchecked_by_check {
                props.insert(format!("not_checked_{check}"), count.into());
            }
        }
        if let Some((check, secs)) = summary.slowest_check {
            props.insert("slowest_check".into(), check.into());
            props.insert("slowest_seconds".into(), secs.into());
        }
        Self {
            event: "scan",
            props,
        }
    }

    /// A repair run that ended (completed, cancelled, or stopped on VSS), with
    /// per-check counts, duration, slowest step, and static fix/failure kinds.
    pub fn repair(summary: &RepairSummary) -> Self {
        let mut props = Map::new();
        props.insert("mode".into(), mode(summary.advanced).into());
        props.insert("seconds".into(), summary.seconds.into());
        if summary.selected > 0 {
            props.insert("selected".into(), summary.selected.into());
        }
        let repaired: u64 = summary.by_check.values().map(|c| c.repaired).sum();
        let failed: u64 = summary.by_check.values().map(|c| c.failed).sum();
        let cancelled: u64 = summary.by_check.values().map(|c| c.cancelled).sum();
        props.insert("repaired".into(), repaired.into());
        props.insert("failed".into(), failed.into());
        if cancelled > 0 {
            props.insert("cancelled".into(), cancelled.into());
        }
        if summary.remaining > 0 {
            props.insert("remaining".into(), summary.remaining.into());
        }
        if let Some(secs) = summary.vss_seconds {
            props.insert("vss_seconds".into(), secs.into());
        }
        if summary.vss_failed {
            props.insert("vss_failed".into(), 1.into());
        }
        for (check, counts) in &summary.by_check {
            if counts.repaired > 0 {
                props.insert(format!("repaired_{check}"), counts.repaired.into());
            }
            if counts.failed > 0 {
                props.insert(format!("repair_failed_{check}"), counts.failed.into());
            }
            if counts.cancelled > 0 {
                props.insert(format!("repair_cancelled_{check}"), counts.cancelled.into());
            }
        }
        if let Some((check, fix, secs)) = &summary.slowest {
            props.insert("slowest_check".into(), check.clone().into());
            props.insert("slowest_fix".into(), (*fix).into());
            props.insert("slowest_seconds".into(), (*secs).into());
        }
        if let Some((fix, reason)) = summary.failed_fix {
            props.insert("failed_fix".into(), fix.into());
            props.insert("failed_reason".into(), reason.into());
        }
        if let Some(fix) = summary.cancelled_fix {
            props.insert("cancelled_fix".into(), fix.into());
        }
        Self {
            event: "repair",
            props,
        }
    }

    /// The report as it is sent: all of it, and the only place that puts one
    /// together.
    ///
    /// `session` is [`new_session`]'s number and `windows` what
    /// [`crate::utils::crash_log::windows_build`] says, of which only the
    /// build number is kept: the edition is not sent.
    pub fn json(&self, session: &str, at: DateTime<Utc>, windows: &str) -> Value {
        let version = env!("CARGO_PKG_VERSION");
        json!([{
            "timestamp": at.to_rfc3339_opts(SecondsFormat::Secs, true),
            "sessionId": session,
            "eventName": self.event,
            "systemProps": {
                "osName": "Windows",
                "osVersion": build_number(windows),
                "isDebug": cfg!(debug_assertions),
                "appVersion": version,
                "sdkVersion": format!("winmedic@{version}"),
            },
            "props": self.props,
        }])
    }

    /// [`Self::json`] laid out for reading.
    pub fn shown(&self, session: &str, at: DateTime<Utc>, windows: &str) -> String {
        serde_json::to_string_pretty(&self.json(session, at, windows)).unwrap_or_default()
    }
}

/// `26200.9550` out of "Windows 11 Pro 25H2, build 26200.9550".
fn build_number(windows: &str) -> &str {
    windows
        .rsplit_once("build ")
        .map_or("unknown", |(_, number)| number)
}

/// The number that ties the reports of one start of WinMedic together, in
/// the form the receiver asks for: the second it was made and eight random
/// digits. The next start makes another, and none is kept anywhere.
pub fn new_session(now: DateTime<Utc>) -> String {
    let random = RandomState::new().hash_one(now.timestamp_nanos_opt()) % 100_000_000;
    format!("{}{random:08}", now.timestamp())
}

/// Post `body` to `receiver`. `Ok` only when the server took it: a 2xx
/// answer that names no error. Aptabase answers 200 to a report it drops,
/// for a missing or unknown key say, and gives the reason in the body.
pub async fn send(
    runner: &dyn CommandRunner,
    receiver: &Receiver,
    body: &str,
    timeout: Duration,
) -> Result<(), String> {
    // Only ever https: the address is WinMedic's own, but a redirect is not.
    if !receiver.url.starts_with("https://") {
        return Err("the receiver's address is not https".to_string());
    }
    let seconds = timeout.as_secs().max(1).to_string();
    let key = format!("App-Key: {}", receiver.app_key);
    let args = [
        CURL_NO_CONFIG,
        "-s",
        "--proto",
        "=https",
        "--max-time",
        &seconds,
        // Not curl's own name and version, which nobody was told about.
        "-A",
        "WinMedic",
        "-H",
        "Content-Type: application/json",
        "-H",
        &key,
        "--data-raw",
        body,
        // The answer, then the status on a line of its own.
        "-w",
        "\n%{http_code}",
        receiver.url,
    ];
    let output = runner
        .run("curl.exe", &args, timeout + Duration::from_secs(2))
        .await?;
    let (answer, status) = output
        .stdout
        .trim_end()
        .rsplit_once('\n')
        .unwrap_or(("", output.stdout.trim()));
    match status.trim() {
        status if status.len() == 3 && status.starts_with('2') => {
            match serde_json::from_str::<Value>(answer) {
                Ok(json) if json.get("error").is_some() => Err(format!(
                    "the server dropped it: {}",
                    json["error"].as_str().unwrap_or("no reason given")
                )),
                _ => Ok(()),
            }
        }
        "" | "000" => Err("no answer from the server".to_string()),
        status => Err(format!("the server answered {status}")),
    }
}

/// The file in the log folder that keeps every report as it went out.
pub const SENT_LOG: &str = "usage-data.log";

/// Past this size the file starts over, so it cannot grow without end.
const SENT_LOG_MAX_BYTES: u64 = 512 * 1024;

/// Write down, in `dir`, what was sent and whether it arrived.
pub fn record(dir: &Path, at: DateTime<Utc>, body: &str, outcome: &Result<(), String>) {
    use std::io::Write;

    let Ok((_pinned_dir, canonical_dir)) = crate::utils::fs_stats::open_pinned_dir(dir, true)
    else {
        return;
    };
    let path = canonical_dir.join(SENT_LOG);
    let full = std::fs::symlink_metadata(&path).is_ok_and(|file| {
        !crate::utils::fs_stats::is_reparse_meta(&file) && file.len() > SENT_LOG_MAX_BYTES
    });
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(!full).write(true).truncate(full);
    let Ok(mut file) = crate::utils::fs_stats::open_verified_file(
        &canonical_dir,
        std::ffi::OsStr::new(SENT_LOG),
        &mut opts,
        0,
    ) else {
        return;
    };
    let outcome = match outcome {
        Ok(()) => "sent".to_string(),
        Err(why) => format!("not sent ({why})"),
    };
    let _ = writeln!(
        file,
        "{} {outcome}: {body}",
        at.to_rfc3339_opts(SecondsFormat::Secs, true)
    );
}

/// Send `body` without holding up the window, and write it into the log
/// folder. What [`crate::app::SystemActions::real`] sends reports with.
///
/// A report that does not arrive is not tried again: nothing depends on it.
pub fn send_in_background(receiver: Receiver, body: String) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let outcome = send(
            &SystemCommandRunner::new(),
            &receiver,
            &body,
            Duration::from_secs(10),
        )
        .await;
        if let Some(dir) = crate::safety::audit::AuditLogger::real().log_dir() {
            record(dir, Utc::now(), &body, &outcome);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use chrono::TimeZone;

    const RECEIVER: Receiver = Receiver {
        where_it_goes: "To an example server in Germany, which does not store your IP address.",
        url: "https://usage.example.test/api/v0/events",
        app_key: "A-EU-0000000000",
    };

    fn noon() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 17, 12, 0, 0).unwrap()
    }

    fn scan() -> Report {
        Report::scan(&ScanSummary {
            advanced: false,
            seconds: 74,
            health: 60,
            found: &["network", "network", "system_cleaner"],
            failed_checks: &["system_integrity"],
            not_checked: &["system_cleaner"],
            slowest_check: Some(("system_cleaner", 71)),
        })
    }

    /// What the window promises under "Where it goes" names everyone who
    /// sees the sender's address, and the reports go out encrypted.
    #[test]
    fn the_receiver_of_this_build_says_who_sees_the_ip_address() {
        let receiver = super::RECEIVER.expect("this build has a receiver");
        assert!(receiver.url.starts_with("https://"), "{}", receiver.url);
        assert!(receiver.url.ends_with("/api/v0/events"), "{}", receiver.url);
        assert!(receiver.app_key.starts_with("A-"), "{}", receiver.app_key);
        for named in [
            "IP address",
            "Cloudflare",
            "own server",
            "does not write it down",
        ] {
            assert!(
                receiver.where_it_goes.contains(named),
                "{named} is missing: {}",
                receiver.where_it_goes
            );
        }
    }

    /// The whole report, so that a field added to it shows up here: what a
    /// user agreed to is this and nothing more.
    #[test]
    fn a_scan_report_is_exactly_these_fields() {
        let sent = scan().json(
            "173184480012345678",
            noon(),
            "Windows 11 Pro 25H2, build 26200.9550",
        );
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            sent,
            json!([{
                "timestamp": "2026-11-17T12:00:00Z",
                "sessionId": "173184480012345678",
                "eventName": "scan",
                "systemProps": {
                    "osName": "Windows",
                    "osVersion": "26200.9550",
                    "isDebug": cfg!(debug_assertions),
                    "appVersion": version,
                    "sdkVersion": format!("winmedic@{version}"),
                },
                "props": {
                    "mode": "easy",
                    "seconds": 74,
                    "health": 60,
                    "findings": 3,
                    "found_network": 2,
                    "found_system_cleaner": 1,
                    "check_failed_system_integrity": 1,
                    "not_checked": 1,
                    "not_checked_system_cleaner": 1,
                    "slowest_check": "system_cleaner",
                    "slowest_seconds": 71,
                },
            }])
        );
    }

    #[test]
    fn a_repair_report_counts_per_check_and_leaves_zeros_out() {
        let mut by_check = BTreeMap::new();
        by_check.insert(
            "network".to_string(),
            CheckRepairCounts {
                repaired: 2,
                failed: 0,
                cancelled: 0,
            },
        );
        by_check.insert(
            "system_integrity".to_string(),
            CheckRepairCounts {
                repaired: 0,
                failed: 1,
                cancelled: 0,
            },
        );
        by_check.insert(
            "system_cleaner".to_string(),
            CheckRepairCounts {
                repaired: 0,
                failed: 0,
                cancelled: 1,
            },
        );
        let summary = RepairSummary {
            advanced: true,
            seconds: 512,
            selected: 4,
            remaining: 0,
            vss_seconds: Some(18),
            vss_failed: false,
            by_check,
            slowest: Some(("system_cleaner".to_string(), "sys_clean_winsxs", 488)),
            failed_fix: Some(("sys_dism_corrupt", "timeout")),
            cancelled_fix: Some("sys_clean_winsxs"),
        };
        let sent = Report::repair(&summary).json("1", noon(), "unknown");
        assert_eq!(
            sent[0]["props"],
            json!({
                "mode": "advanced",
                "seconds": 512,
                "selected": 4,
                "repaired": 2,
                "failed": 1,
                "cancelled": 1,
                "vss_seconds": 18,
                "repaired_network": 2,
                "repair_failed_system_integrity": 1,
                "repair_cancelled_system_cleaner": 1,
                "slowest_check": "system_cleaner",
                "slowest_fix": "sys_clean_winsxs",
                "slowest_seconds": 488,
                "failed_fix": "sys_dism_corrupt",
                "failed_reason": "timeout",
                "cancelled_fix": "sys_clean_winsxs",
            })
        );
        assert_eq!(sent[0]["eventName"], "repair");
        assert_eq!(sent[0]["systemProps"]["osVersion"], "unknown");
    }

    #[test]
    fn fix_kind_and_failure_reason_strip_all_pc_specific_text() {
        for (issue_id, kind) in [
            ("sys_clean_winsxs", "sys_clean_winsxs"),
            ("sys_clean_windows_old", "sys_clean_windows_old"),
            (r"dev_no_driver_USB\VID_046D_Bob", "dev_no_driver"),
            ("sched_failing_bobs_backup_1234", "sched_failing"),
            ("reg_orphaned_hkcu_secret_app_abcd", "reg_orphaned_hkcu"),
            ("net_nrpt_dead_corp_example_com", "net_nrpt_dead"),
            ("net_stale_route_10_0_0_53", "net_stale_route"),
            ("tweak_ifeo_bobs_tool_exe", "tweak_ifeo"),
            ("storage_reliability_serial_0042", "storage_reliability"),
            ("audio_apo_crash_bobs_dll_650720ec", "audio_apo_crash"),
            ("audio_svc_stopped_audiosrv", "audio_svc_stopped"),
            ("shell_folder_documents", "shell_folder"),
            ("tweak_system_acl_program_data", "tweak_system_acl"),
            (r"C:\Users\Bob\custom", "other"),
        ] {
            assert_eq!(fix_kind(issue_id), kind, "{issue_id}");
        }

        assert_eq!(
            failure_reason_kind("Command 'dism.exe' timed out after 900s"),
            "timeout"
        );
        assert_eq!(
            failure_reason_kind("Failed to spawn: Access is denied (os error 5)"),
            "access_denied"
        );
        assert_eq!(
            failure_reason_kind(
                "Browser caches failed: none of the 5 files could be removed (all locked, 12 MB still in use)"
            ),
            "locked_files"
        );
        assert_eq!(
            failure_reason_kind("DISM error during StartComponentCleanup: 0x800f081f"),
            "dism_error"
        );
        assert_eq!(
            failure_reason_kind("Something naming C:\\Users\\Bob\\file.txt"),
            "other"
        );
    }

    /// The edition and the release ("Pro 25H2") stay on the PC.
    #[test]
    fn only_the_build_number_of_windows_is_sent() {
        assert_eq!(
            build_number("Windows 11 Pro 25H2, build 26200.9550"),
            "26200.9550"
        );
        assert_eq!(build_number("unknown"), "unknown");
        let text = scan().shown("1", noon(), "Windows 11 Pro 25H2, build 26200.9550");
        assert!(
            !text.contains("25H2") && !text.contains("Windows 11"),
            "{text}"
        );
    }

    #[test]
    fn what_is_shown_is_what_is_sent() {
        let report = scan();
        let shown = report.shown("1", noon(), "build 1");
        let sent = report.json("1", noon(), "build 1");
        assert_eq!(serde_json::from_str::<Value>(&shown).unwrap(), sent);
    }

    #[test]
    fn a_session_number_is_the_second_and_eight_digits_and_new_each_time() {
        let first = new_session(noon());
        assert!(first.starts_with(&noon().timestamp().to_string()));
        assert_eq!(first.len(), noon().timestamp().to_string().len() + 8);
        assert!(first.chars().all(|c| c.is_ascii_digit()));
        // Eight random digits: three in a row alike would be one in 10^16.
        assert!(new_session(noon()) != first || new_session(noon()) != first);
    }

    #[tokio::test]
    async fn a_report_is_posted_with_curl_over_https_only() {
        let mock = MockCommandRunner::new();
        mock.add_response("curl.exe", CmdOutput::ok("{}\n200"));
        let body = scan().json("1", noon(), "build 1").to_string();

        assert_eq!(
            send(&mock, &RECEIVER, &body, Duration::from_secs(10)).await,
            Ok(())
        );
        let ran = mock.executed();
        assert_eq!(ran.len(), 1);
        // First, or curl has read the user's .curlrc by then.
        assert!(ran[0].starts_with("curl.exe -q "), "{}", ran[0]);
        assert!(ran[0].contains("--proto =https"), "{}", ran[0]);
        assert!(ran[0].contains("App-Key: A-EU-0000000000"), "{}", ran[0]);
        assert!(ran[0].contains(&body), "{}", ran[0]);
        assert!(ran[0].ends_with(RECEIVER.url), "{}", ran[0]);

        let plain = Receiver {
            url: "http://usage.example.test/api/v0/events",
            ..RECEIVER
        };
        assert!(
            send(&mock, &plain, &body, Duration::from_secs(10))
                .await
                .is_err()
        );
        assert_eq!(mock.executed().len(), 1, "nothing was run for http");
    }

    #[tokio::test]
    async fn only_a_2xx_answer_is_an_arrival() {
        for taken in ["{}\n200", "\n202", "204", "{\"ok\":true}\n200"] {
            let mock = MockCommandRunner::new();
            mock.add_response("curl.exe", CmdOutput::ok(taken));
            assert_eq!(
                send(&mock, &RECEIVER, "[]", Duration::from_secs(10)).await,
                Ok(()),
                "{taken}"
            );
        }
        for (answer, expected) in [
            // What Aptabase answers when it records nothing.
            (
                "{\"error\":\"Missing App-Key header. Events are not being recorded.\"}\n200",
                "the server dropped it: Missing App-Key header. Events are not being recorded.",
            ),
            ("Unauthorized\n401", "the server answered 401"),
            ("401", "the server answered 401"),
            ("302", "the server answered 302"),
            ("000", "no answer from the server"),
            ("", "no answer from the server"),
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("curl.exe", CmdOutput::ok(answer));
            assert_eq!(
                send(&mock, &RECEIVER, "[]", Duration::from_secs(10)).await,
                Err(expected.to_string())
            );
        }
    }

    /// What curl printed for the sender's own command line against the real
    /// receiver (tests/fixtures/README.md): the answers above are typed, these
    /// are captured.
    #[tokio::test]
    async fn the_receivers_real_answers_are_read_as_what_they_are() {
        let captured: [(&[u8], Result<(), String>); 4] = [
            (
                include_bytes!("../../tests/fixtures/console/curl_usage_report_accepted.bin"),
                Ok(()),
            ),
            (
                include_bytes!("../../tests/fixtures/console/curl_usage_report_unknown_key.bin"),
                Err(
                    "the server dropped it: Application not found with given app key: \
                     A-SH-0000000000. Events are not being recorded."
                        .to_string(),
                ),
            ),
            (
                include_bytes!("../../tests/fixtures/console/curl_usage_report_rate_limited.bin"),
                Err("the server answered 429".to_string()),
            ),
            (
                include_bytes!("../../tests/fixtures/console/curl_usage_report_no_answer.bin"),
                Err("no answer from the server".to_string()),
            ),
        ];
        for (bytes, expected) in captured {
            let printed = String::from_utf8(bytes.to_vec()).unwrap();
            let mock = MockCommandRunner::new();
            mock.add_response("curl.exe", CmdOutput::ok(printed.clone()));
            assert_eq!(
                send(&mock, &RECEIVER, "[]", Duration::from_secs(10)).await,
                expected,
                "{printed:?}"
            );
        }
    }

    #[test]
    fn every_report_is_written_down_as_it_went_out() {
        let dir = std::env::temp_dir().join(format!("winmedic_usage_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        record(&dir, noon(), "[1]", &Ok(()));
        record(&dir, noon(), "[2]", &Err("no answer".to_string()));
        assert_eq!(
            std::fs::read_to_string(dir.join(SENT_LOG)).unwrap(),
            "2026-11-17T12:00:00Z sent: [1]\n2026-11-17T12:00:00Z not sent (no answer): [2]\n"
        );

        // Past its size the file starts over with the newest report.
        let filler = "x".repeat(SENT_LOG_MAX_BYTES as usize);
        record(&dir, noon(), &filler, &Ok(()));
        record(&dir, noon(), "[3]", &Ok(()));
        assert_eq!(
            std::fs::read_to_string(dir.join(SENT_LOG)).unwrap(),
            "2026-11-17T12:00:00Z sent: [3]\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sub_second_timeout_clamps_curl_max_time_to_one_second() {
        let mock = MockCommandRunner::new();
        mock.add_response("curl.exe", CmdOutput::ok("{}\n200"));
        send(&mock, &RECEIVER, "[]", Duration::from_millis(250))
            .await
            .unwrap();
        let ran = mock.executed();
        assert!(ran[0].contains("--max-time 1"), "{}", ran[0]);
    }

    #[test]
    fn record_creates_missing_directory_automatically() {
        let dir = std::env::temp_dir()
            .join(format!("winmedic_usage_missing_{}", std::process::id()))
            .join("nested");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());

        record(&dir, noon(), "[1]", &Ok(()));
        assert!(dir.join(SENT_LOG).exists());

        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
