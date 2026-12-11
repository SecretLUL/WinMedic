//! Configurable mock [`CommandRunner`] for deterministic unit and integration tests.

use crate::utils::cmd::{CmdOutput, CommandRunner, timed_out};
use crate::utils::pnp::PnpDevice;
use crate::utils::registry::RegValue;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// `(trigger, devices)`, see [`MockCommandRunner::set_devices_after`].
type DevicesAfter = (String, Vec<PnpDevice>);

/// `(match_substring, argument, bytes)`, see
/// [`MockCommandRunner::add_written_file`].
type WrittenFile = (String, usize, Vec<u8>);

type CmdResult = Result<CmdOutput, String>;
type ResponseEntries = Vec<(String, CmdResult)>;
type ResponseAfterEntries = Vec<(String, String, CmdResult)>;
type SequenceEntries = Vec<(String, VecDeque<CmdResult>)>;
type RegistryValueEntries = Vec<(String, Result<Vec<RegValue>, String>)>;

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
    registry_values: Arc<Mutex<RegistryValueEntries>>,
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
    pub fn add_error(&self, match_substring: impl Into<String>, error: impl Into<String>) {
        self.responses
            .lock()
            .unwrap()
            .push((match_substring.into(), Err(error.into())));
    }

    /// Register a timeout error (recognized by [`crate::utils::cmd::is_timeout`])
    /// for commands matching `match_substring`.
    pub fn add_timeout(
        &self,
        match_substring: impl Into<String>,
        program: impl Into<String>,
        duration: Duration,
    ) {
        let msg = timed_out(&program.into(), duration);
        self.add_error(match_substring, msg);
    }

    /// Register a sequence of responses drained in order for commands matching
    /// `match_substring`. Takes precedence over static `add_response` while
    /// items remain in the queue.
    pub fn add_sequence(
        &self,
        match_substring: impl Into<String>,
        outputs: impl IntoIterator<Item = Result<CmdOutput, String>>,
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
        F: Fn(&str, &[&str]) -> Option<Result<CmdOutput, String>> + Send + Sync + 'static,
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

    /// Configure an answer for [`CommandRunner::registry_string_values`].
    pub fn set_registry_string_values(
        &self,
        key: impl Into<String>,
        result: Result<Vec<RegValue>, String>,
    ) {
        self.registry_values
            .lock()
            .unwrap()
            .push((key.into(), result));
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
    ) -> Result<CmdOutput, String> {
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
                std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))?;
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

        Err(format!(
            "No mock response configured for command: '{}'",
            full_cmd
        ))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout_duration: Duration,
    ) -> Result<CmdOutput, String> {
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

    fn registry_string_values(&self, key: &str) -> Option<Result<Vec<RegValue>, String>> {
        self.registry_values
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, res)| res.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::is_timeout;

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
                .unwrap_err(),
            "spawn refused"
        );
        let timeout_err = mock
            .run("slow.exe", &[], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(is_timeout(&timeout_err), "{timeout_err}");
        assert_eq!(
            mock.run("hook.exe", &["a", "b"], Duration::from_secs(1))
                .await
                .unwrap()
                .stdout,
            "a,b"
        );
    }
}
