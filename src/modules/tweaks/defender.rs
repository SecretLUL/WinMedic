use super::policies::{PolicyHit, is_on};
use crate::engine::issue::Severity;
use crate::utils::registry::RegKeyValues;

pub const DEFENDER_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
pub(super) const DEFENDER_RTP_POLICY_KEY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
pub const DEFENDER_OFF: &str = "tweak_policy_defender_off";
/// What `gpupdate.exe` is given to have Windows announce a refresh of the
/// computer's policies, as it was run when Defender came back on (#296).
pub(super) const POLICY_REFRESH_ARGS: &[&str] = &["/target:computer", "/force"];

/// The policy values debloat tools set to switch Microsoft Defender off,
/// among `defender` (its policy key, read with `/s`).
pub fn defender_policy_hit(defender: &[RegKeyValues]) -> Option<PolicyHit> {
    let values: Vec<(&'static str, &'static str)> = [
        (DEFENDER_POLICY_KEY, "DisableAntiSpyware"),
        (DEFENDER_POLICY_KEY, "DisableAntiVirus"),
        (DEFENDER_RTP_POLICY_KEY, "DisableRealtimeMonitoring"),
        (DEFENDER_RTP_POLICY_KEY, "DisableBehaviorMonitoring"),
        (DEFENDER_RTP_POLICY_KEY, "DisableOnAccessProtection"),
        (DEFENDER_RTP_POLICY_KEY, "DisableIOAVProtection"),
        (DEFENDER_RTP_POLICY_KEY, "DisableScanOnRealtimeEnable"),
    ]
    .into_iter()
    .filter(|(key, name)| is_on(defender, key, name))
    .collect();
    (!values.is_empty()).then_some(PolicyHit {
        id: DEFENDER_OFF,
        title: "Microsoft Defender is switched off by policy",
        severity: Severity::Critical,
        description: "A policy switches Microsoft Defender's protection off, and no other antivirus is active. Debloat tools set it; this PC is unprotected against malware.",
        values,
    })
}

/// Whether Defender's real-time protection runs (`MP|True`), and every
/// antivirus Windows Security knows as `AV|productState|instanceGuid|name`.
/// `True`, the state number and the GUID are the same in every language.
/// A query that fails prints `MP|FAILED|...` or `AV|FAILED|...`: the list of
/// products was read with `SilentlyContinue`, so "Windows Security did not
/// answer" and "no antivirus" looked the same.
pub(super) const DEFENDER_STATUS_SCRIPT: &str = "try { 'MP|{0}' -f (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { 'MP|FAILED|' + $_.FullyQualifiedErrorId }; try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { 'AV|{0}|{1}|{2}' -f $_.productState, $_.instanceGuid, $_.displayName } } catch { 'AV|FAILED|' + $_.FullyQualifiedErrorId }";

/// Whether `dsregcmd /status` says the device is joined to Entra ID
/// (`AzureAdJoined : YES`) or to an on-premises registration service
/// (`EnterpriseJoined : YES`). The tool prints English on every Windows.
/// `WorkplaceJoined`, a work account added to a private PC, is no join.
pub fn parse_entra_joined(dsregcmd_status: &str) -> bool {
    dsregcmd_status.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            matches!(name.trim(), "AzureAdJoined" | "EnterpriseJoined") && value.trim() == "YES"
        })
    })
}

/// Microsoft Defender's `instanceGuid` in Windows Security.
const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

/// What [`DEFENDER_STATUS_SCRIPT`] printed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefenderStatus {
    /// Real-time protection on; `false` also when Defender does not answer.
    pub realtime_on: bool,
    /// Other antivirus products Windows Security reports switched on.
    pub other_antivirus: Vec<String>,
    /// Defender did not say whether its protection runs. A Defender that
    /// is switched off does not answer either, so this alone still counts
    /// as off.
    pub realtime_failed: bool,
    /// Windows Security did not list the antivirus products: whether
    /// another one protects this PC is not known.
    pub antivirus_failed: bool,
}

pub fn parse_defender_status(output: &str) -> DefenderStatus {
    let mut status = DefenderStatus::default();
    for line in output.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("MP|") {
            status.realtime_on = rest.eq_ignore_ascii_case("True");
            status.realtime_failed = rest.starts_with("FAILED");
        } else if line.starts_with("AV|FAILED") {
            status.antivirus_failed = true;
        } else if let Some(rest) = line.strip_prefix("AV|") {
            let mut fields = rest.splitn(3, '|');
            let (Some(state), Some(guid), Some(name)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            // Bits 12-15 of productState: 1 is switched on.
            let on = state.parse::<u32>().is_ok_and(|s| (s >> 12) & 0xF == 1);
            if on && !guid.eq_ignore_ascii_case(DEFENDER_GUID) {
                status.other_antivirus.push(name.to_string());
            }
        }
    }
    status
}
