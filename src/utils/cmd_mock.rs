//! Configurable mock [`CommandRunner`] for deterministic unit and integration tests.

use crate::utils::cmd::{CmdOutput, CommandRunner, timed_out};
use crate::utils::error::OpError;
use crate::utils::pnp::PnpDevice;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// `(trigger, devices)`, see [`MockCommandRunner::set_devices_after`].
type DevicesAfter = (String, Vec<PnpDevice>);

/// `(match_substring, argument, bytes)`, see
/// [`MockCommandRunner::add_written_file`].
type WrittenFile = (String, usize, Vec<u8>);

type CmdResult = Result<CmdOutput, OpError>;
type ResponseEntries = Vec<(String, CmdResult)>;
type ResponseAfterEntries = Vec<(String, String, CmdResult)>;
type SequenceEntries = Vec<(String, VecDeque<CmdResult>)>;

/// Custom callback hook matching `(program, args)` to an optional result.
type CommandHook = Arc<dyn Fn(&str, &[&str]) -> Option<CmdResult> + Send + Sync + 'static>;

/// Mock runner allowing tests to inject canned command outputs, sequenced
/// responses, errors/timeouts, callbacks, and verify executed commands.
#[derive(Default, Clone)]
pub struct MockCommandRunner {
    responses: Arc<Mutex<ResponseEntries>>,
    /// `(trigger, match_substring, output)`, see [`Self::add_response_after`].
    responses_after: Arc<Mutex<ResponseAfterEntries>>,
    /// Ordered per-pattern response queues drained one per matching call.
    sequences: Arc<Mutex<SequenceEntries>>,
    /// Custom callback hooks evaluated before static responses.
    hooks: Arc<Mutex<Vec<CommandHook>>>,
    default_response: Arc<Mutex<Option<CmdOutput>>>,
    executed_commands: Arc<Mutex<Vec<String>>>,
    devices: Arc<Mutex<Vec<PnpDevice>>>,
    devices_after: Arc<Mutex<Vec<DevicesAfter>>>,
    written_files: Arc<Mutex<Vec<WrittenFile>>>,
}

impl MockCommandRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_success() -> Self {
        let mock = Self::default();
        *mock.default_response.lock().unwrap() = Some(CmdOutput::ok(""));
        mock
    }

    /// Register a mock response for commands matching `match_substring`.
    pub fn add_response(&self, match_substring: impl Into<String>, output: CmdOutput) {
        self.responses
            .lock()
            .unwrap()
            .push((match_substring.into(), Ok(output)));
    }

    /// Register a transport/spawn error for commands matching `match_substring`.
    pub fn add_error(&self, match_substring: impl Into<String>, error: impl Into<OpError>) {
        self.responses
            .lock()
            .unwrap()
            .push((match_substring.into(), Err(error.into())));
    }

    /// Register a timeout error for commands matching `match_substring`.
    pub fn add_timeout(
        &self,
        match_substring: impl Into<String>,
        program: impl Into<String>,
        duration: Duration,
    ) {
        let err = timed_out(&program.into(), duration);
        self.add_error(match_substring, err);
    }

    /// Register a sequence of responses drained in order for commands matching
    /// `match_substring`. Takes precedence over static `add_response` while
    /// items remain in the queue.
    pub fn add_sequence(
        &self,
        match_substring: impl Into<String>,
        outputs: impl IntoIterator<Item = Result<CmdOutput, OpError>>,
    ) {
        self.sequences
            .lock()
            .unwrap()
            .push((match_substring.into(), outputs.into_iter().collect()));
    }

    /// Register a custom callback evaluated before canned responses. Return
    /// `Some(result)` to answer the command or `None` to fall through.
    pub fn on_command<F>(&self, hook: F)
    where
        F: Fn(&str, &[&str]) -> Option<Result<CmdOutput, OpError>> + Send + Sync + 'static,
    {
        self.hooks.lock().unwrap().push(Arc::new(hook));
    }

    /// Like [`Self::add_response`], but only once a command matching
    /// `trigger` has run - the state a repair leaves behind, which is what
    /// its read-back has to see. Takes precedence over `add_response`.
    pub fn add_response_after(
        &self,
        trigger: impl Into<String>,
        match_substring: impl Into<String>,
        output: CmdOutput,
    ) {
        self.responses_after.lock().unwrap().push((
            trigger.into(),
            match_substring.into(),
            Ok(output),
        ));
    }

    /// What [`Self::executed`] lists where a module waited in
    /// [`CommandRunner::after_pending_powershell`].
    pub const WAITED_FOR_POWERSHELL: &'static str = "(waited for the pending PowerShell calls)";

    /// Retrieve all executed command strings.
    pub fn executed(&self) -> Vec<String> {
        self.executed_commands.lock().unwrap().clone()
    }

    /// The devices [`CommandRunner::connected_devices`] answers with.
    pub fn set_devices(&self, devices: Vec<PnpDevice>) {
        *self.devices.lock().unwrap() = devices;
    }

    /// Like [`Self::set_devices`], but only once a command matching `trigger`
    /// has run. Takes precedence over `set_devices`.
    pub fn set_devices_after(&self, trigger: impl Into<String>, devices: Vec<PnpDevice>) {
        self.devices_after
            .lock()
            .unwrap()
            .push((trigger.into(), devices));
    }

    /// For a command that writes a file, such as `reg export`: whenever a
    /// command matching `match_substring` runs, `bytes` are written to the
    /// file its argument number `argument` names. What it answers is set
    /// with [`Self::add_response`] as for any other command.
    pub fn add_written_file(
        &self,
        match_substring: impl Into<String>,
        argument: usize,
        bytes: impl Into<Vec<u8>>,
    ) {
        self.written_files
            .lock()
            .unwrap()
            .push((match_substring.into(), argument, bytes.into()));
    }
}

#[async_trait::async_trait]
impl CommandRunner for MockCommandRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        _timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        let full_cmd = format!("{} {}", program, args.join(" "));
        let matches = |pattern: &str| full_cmd.contains(pattern) || program.contains(pattern);

        let mut executed = self.executed_commands.lock().unwrap();
        let after = self
            .responses_after
            .lock()
            .unwrap()
            .iter()
            .find(|(trigger, pattern, _)| {
                matches(pattern) && executed.iter().any(|done| done.contains(trigger.as_str()))
            })
            .map(|(_, _, output)| output.clone());
        executed.push(full_cmd.clone());
        drop(executed);

        for (pattern, argument, bytes) in self.written_files.lock().unwrap().iter() {
            if let Some(path) = args.get(*argument).filter(|_| matches(pattern)) {
                std::fs::write(path, bytes)
                    .map_err(|e| OpError::from_io(format!("{path}: {e}"), &e))?;
            }
        }

        // 1. Custom callback hooks.
        let hooks = self.hooks.lock().unwrap().clone();
        for hook in &hooks {
            if let Some(res) = hook(program, args) {
                return res;
            }
        }

        // 2. Sequenced responses.
        {
            let mut seqs = self.sequences.lock().unwrap();
            for (pattern, queue) in seqs.iter_mut() {
                if matches(pattern)
                    && let Some(next) = queue.pop_front()
                {
                    return next;
                }
            }
        }

        // 3. Post-trigger responses.
        if let Some(output) = after {
            return output;
        }

        // 4. Static pattern responses.
        let responses = self.responses.lock().unwrap();
        for (pattern, output) in responses.iter() {
            if matches(pattern) {
                return output.clone();
            }
        }

        // 5. Default fallback.
        let def = self.default_response.lock().unwrap();
        if let Some(ref default_out) = *def {
            return Ok(default_out.clone());
        }

        Err(OpError::other(format!(
            "No mock response configured for command: '{}'",
            full_cmd
        )))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, OpError> {
        let res = self.run(program, args, timeout_duration).await?;
        if let Some(ref tx) = log_tx {
            for line in res.stdout.lines() {
                let _ = tx.send(line.to_string()).await;
            }
            for line in res.stderr.lines() {
                let _ = tx.send(format!("[STDERR] {}", line)).await;
            }
        }
        Ok(res)
    }

    async fn after_pending_powershell(&self) {
        self.executed_commands
            .lock()
            .unwrap()
            .push(Self::WAITED_FOR_POWERSHELL.to_string());
    }

    async fn connected_devices(&self) -> Result<Vec<PnpDevice>, String> {
        let executed = self.executed_commands.lock().unwrap();
        let after = self
            .devices_after
            .lock()
            .unwrap()
            .iter()
            .find(|(trigger, _)| executed.iter().any(|done| done.contains(trigger.as_str())))
            .map(|(_, devices)| devices.clone());
        Ok(after.unwrap_or_else(|| self.devices.lock().unwrap().clone()))
    }
}

#[cfg(test)]
impl MockCommandRunner {
    fn add_ok_all(&self, entries: &[(&str, &str)]) {
        for &(pat, out) in entries {
            self.add_response(pat, CmdOutput::ok(out));
        }
    }

    /// Insert a response ahead of static patterns to override baseline defaults.
    pub fn override_response(&self, pat: impl Into<String>, output: CmdOutput) {
        self.responses
            .lock()
            .unwrap()
            .insert(0, (pat.into(), Ok(output)));
    }

    /// Insert a transport/spawn error ahead of static patterns.
    pub fn override_error(&self, pat: impl Into<String>, error: impl Into<OpError>) {
        self.responses
            .lock()
            .unwrap()
            .insert(0, (pat.into(), Err(error.into())));
    }

    /// Insert a timeout error ahead of static patterns.
    pub fn override_timeout(&self, pat: impl Into<String>, prog: impl Into<String>, d: Duration) {
        self.override_error(pat, timed_out(&prog.into(), d));
    }

    /// Chainable override returning `self` for inline mock setup.
    pub fn with_override(self, pat: impl Into<String>, output: CmdOutput) -> Self {
        self.override_response(pat, output);
        self
    }

    /// Baseline "healthy PC" mock covering cleaner, tweaks, and network defaults.
    pub fn healthy_pc() -> Self {
        use crate::utils::service::test_support::{sc_qc_output, sc_query_output};
        let mock = Self::new();
        mock.add_healthy_driver_store();
        mock.add_healthy_tweaks_checks();
        mock.add_healthy_network_extras();
        let dism_ok =
            "Number of Reclaimable Packages : 0\nComponent Store Cleanup Recommended : No\n";
        mock.add_ok_all(&[
            ("AnalyzeComponentStore", dism_ok),
            (
                "StartComponentCleanup",
                "The operation completed successfully.",
            ),
            ("query type=", &sc_query_output("x", 4)),
            ("sc.exe", &sc_qc_output("x", 3)),
        ]);
        mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
        mock
    }

    /// Populate a healthy signed driver store (`pnputil.exe` + `Win32_PnPSignedDriver`).
    pub fn add_healthy_driver_store(&self) {
        let pnp = "Published Name:     oem1.inf\r\nOriginal Name:      demo.inf\r\nProvider Name:      Contoso\r\nClass Name:         System\r\nClass GUID:         {4d36e97d-e325-11ce-bfc1-08002be10318}\r\nDriver Version:     01/01/2026 1.0.0.0\r\nSigner Name:        Microsoft Windows Hardware Compatibility Publisher\r\n";
        let drv =
            "oem1.inf|Contoso|{4d36e97d-e325-11ce-bfc1-08002be10318}|1.0.0.0|ROOT\\DEMO\\0000\r\n";
        self.add_ok_all(&[("pnputil.exe", pnp), ("Win32_PnPSignedDriver", drv)]);
    }

    /// Populate standalone workgroup/Entra membership responses.
    pub fn add_standalone_membership(&self) {
        let dsreg = include_bytes!("../../tests/fixtures/console/dsregcmd_status.bin");
        let dsreg = crate::utils::decode::decode_output(dsreg);
        self.add_ok_all(&[("PartOfDomain", "False\r\n"), ("dsregcmd.exe", &dsreg)]);
    }

    /// Populate healthy tweaks registry checks (`Path`, `exefile`, `Userinit`).
    pub fn add_healthy_tweaks_reg_checks(&self) {
        self.add_ok_all(&[
            (r"Session Manager\Environment", "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\r\n    Path    REG_EXPAND_SZ    %SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\Wbem\r\n"),
            (r"HKLM\SOFTWARE\Classes\exefile\shell\open\command", "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\exefile\\shell\\open\\command\r\n    (Default)    REG_SZ    \"%1\" %*\r\n"),
            ("/v Userinit", "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    C:\\Windows\\system32\\userinit.exe,\r\n"),
        ]);
    }

    /// Populate healthy tweaks PowerShell checks (firewall, Secure Boot, event log).
    pub fn add_healthy_tweaks_ps_checks(&self) {
        let fw = r#"{"fw_ok":true,"profiles":[{"name":"Domain","enabled":"True","default_inbound":"NotConfigured","default_outbound":"NotConfigured"},{"name":"Private","enabled":"True","default_inbound":"NotConfigured","default_outbound":"NotConfigured"},{"name":"Public","enabled":"True","default_inbound":"NotConfigured","default_outbound":"NotConfigured"}],"active_categories":["Public"],"sc_ok":true,"products":[]}"#;
        let sb = r#"{"ok":true,"firmware":"UEFI","secure_boot":true}"#;
        self.add_ok_all(&[
            ("Get-NetFirewallProfile", fw),
            ("Confirm-SecureBootUEFI", sb),
            ("wevtutil.exe", ""),
        ]);
    }

    /// Populate healthy tweaks extra checks (PS checks, Secure Boot CA, reg checks).
    pub fn add_healthy_tweaks_extra_checks(&self) {
        self.add_healthy_tweaks_ps_checks();
        let sb_ca = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing\r\n    UEFICA2023Status    REG_SZ    Updated\r\n    WindowsUEFICA2023Capable    REG_DWORD    0x2\r\n";
        self.add_response(r"SecureBoot\Servicing", CmdOutput::ok(sb_ca));
        self.add_healthy_tweaks_reg_checks();
    }

    /// Populate membership, BCD, Defender prefs, and tweaks extra checks.
    pub fn add_healthy_tweaks_checks(&self) {
        self.add_standalone_membership();
        self.add_ok_all(&[
            ("BcdStore", r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
            (
                "Get-MpPreference",
                r#"{"ok":true,"paths":[],"extensions":[]}"#,
            ),
        ]);
        self.add_healthy_tweaks_extra_checks();
    }

    /// Populate healthy network baseline checks (TCP setting, routes, event log, ping).
    pub fn add_healthy_network_extras(&self) {
        self.add_ok_all(&[
            ("Get-NetTCPSetting", "3|Normal\r\n"),
            (
                "Get-NetRoute",
                r#"{"adapters":[],"interfaces":[],"routes":[]}"#,
            ),
            ("wevtutil.exe", ""),
            ("ping.exe", "Antwort von 1.1.1.1: Bytes=32 Zeit=7ms TTL=57"),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::is_timeout;

    #[tokio::test]
    async fn healthy_pc_supports_overrides_over_baseline_defaults() {
        let mock =
            MockCommandRunner::healthy_pc().with_override("reg.exe", CmdOutput::ok("OVERRIDDEN"));
        mock.override_error("broken.exe", "boom");
        mock.override_timeout("slow.exe", "slow.exe", Duration::from_secs(3));
        assert_eq!(
            mock.run("reg.exe", &["query"], Duration::from_secs(1))
                .await
                .unwrap()
                .stdout,
            "OVERRIDDEN"
        );
        assert_eq!(
            mock.run("broken.exe", &[], Duration::from_secs(1))
                .await
                .unwrap_err()
                .as_str(),
            "boom"
        );
        assert!(
            mock.run("slow.exe", &[], Duration::from_secs(1))
                .await
                .unwrap_err()
                .is_timeout()
        );
    }

    #[tokio::test]
    async fn mock_supports_sequences_errors_timeouts_and_hooks() {
        let mock = MockCommandRunner::new();
        mock.add_sequence(
            "sc.exe",
            [
                Ok(CmdOutput::ok("STOP_PENDING")),
                Ok(CmdOutput::ok("STOPPED")),
            ],
        );
        mock.add_error("broken.exe", "spawn refused");
        mock.add_timeout("slow.exe", "slow.exe", Duration::from_secs(5));
        mock.on_command(|program, args| {
            (program == "hook.exe").then(|| Ok(CmdOutput::ok(args.join(","))))
        });

        assert_eq!(
            mock.run("sc.exe", &["query"], Duration::from_secs(1))
                .await
                .unwrap()
                .stdout,
            "STOP_PENDING"
        );
        assert_eq!(
            mock.run("sc.exe", &["query"], Duration::from_secs(1))
                .await
                .unwrap()
                .stdout,
            "STOPPED"
        );
        assert_eq!(
            mock.run("broken.exe", &[], Duration::from_secs(1))
                .await
                .unwrap_err()
                .as_str(),
            "spawn refused"
        );
        let timeout_err = mock
            .run("slow.exe", &[], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(
            timeout_err.is_timeout() && is_timeout(timeout_err.as_str()),
            "{timeout_err}"
        );
        assert_eq!(
            mock.run("hook.exe", &["a", "b"], Duration::from_secs(1))
                .await
                .unwrap()
                .stdout,
            "a,b"
        );
    }
}
