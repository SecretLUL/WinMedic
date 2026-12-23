//! Deep transactional Windows registry module (`SafeRegistry`) backed by a
//! single two-adapter [`RegistryStore`] seam.
//!
//! All Win32/WOW64 registry access, pre-mutation backup anchoring, mutation,
//! and mandatory read-back verification live here instead of being duplicated
//! across repair modules:
//! - [`SafeRegistry`] enforces backup-before-mutate ordering (aborting before
//!   any write/delete if any backup fails), WOW64 view selection, and read-back
//!   verification after every write or delete.
//! - [`RegistryStore`] is the sole registry seam in WinMedic, backed by two
//!   adapters:
//!   1. [`WindowsRegistryStore`] — production Win32 (`winreg`) + `reg.exe`
//!      adapter (with a `via_runner` mode for `MockCommandRunner` tests that
//!      never touches the host registry).
//!   2. [`InMemoryRegistryStore`] — pure in-memory adapter supporting WOW64
//!      32/64-bit views, typed values, UTF-16LE `.reg` exports, and fault
//!      injection for deterministic Zone A/B tests.

use crate::safety::reg_backup::{BackupRecord, RegBackupManager, default_backup_dir};
use crate::utils::cmd::CommandRunner;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Where Explorer is told not to load a shell extension: one value per CLSID.
///
/// Defined here so both `safety::reg_backup` (rollback cleanup) and
/// `modules::shell_extensions` share the exact key without inverting `safety`
/// onto `modules`.
pub const SHELL_EXTENSIONS_BLOCKED_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

/// Prefix written to every value under [`SHELL_EXTENSIONS_BLOCKED_KEY`] that
/// WinMedic adds, allowing rollback to remove only WinMedic's blocks while
/// preserving entries written by other programs.
pub const SHELL_EXTENSIONS_BLOCKED_PREFIX: &str = "Blocked by WinMedic: ";

/// Group Policy key controlling Windows Update behaviour.
pub const WU_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";

/// One value as `reg query` or [`RegistryStore`] represents it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValue {
    pub name: String,
    /// `REG_DWORD`, `REG_QWORD`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_BINARY`, ...
    pub kind: String,
    /// The data as printed: `0x1` for a DWORD, text for a string, `\0`-joined
    /// for `REG_MULTI_SZ`, lowercase hex for `REG_BINARY`.
    pub data: String,
}

impl RegValue {
    /// The value as a number, for `REG_DWORD` and `REG_QWORD`.
    pub fn number(&self) -> Option<u64> {
        let trimmed = self.data.trim();
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))?;
        u64::from_str_radix(hex, 16).ok()
    }
}

/// A key and the values directly under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegKeyValues {
    pub key: String,
    pub values: Vec<RegValue>,
}

impl RegKeyValues {
    pub fn value(&self, name: &str) -> Option<&RegValue> {
        self.values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
    }
}

/// Registry architecture view for WOW64 redirection control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RegView {
    /// Default native process view (64-bit on 64-bit Windows).
    #[default]
    Default,
    /// Explicit 64-bit registry view (`KEY_WOW64_64KEY`).
    Wow64_64,
    /// Explicit 32-bit registry view (`KEY_WOW64_32KEY` / `/reg:32`).
    Wow64_32,
}

/// Strongly typed registry value payload used for transactional writes and
/// read-back verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegData {
    Dword(u32),
    Qword(u64),
    Sz(String),
    ExpandSz(String),
    MultiSz(Vec<String>),
    Binary(Vec<u8>),
}

impl RegData {
    /// Canonical Windows registry type name (`REG_DWORD`, `REG_SZ`, ...).
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Dword(_) => "REG_DWORD",
            Self::Qword(_) => "REG_QWORD",
            Self::Sz(_) => "REG_SZ",
            Self::ExpandSz(_) => "REG_EXPAND_SZ",
            Self::MultiSz(_) => "REG_MULTI_SZ",
            Self::Binary(_) => "REG_BINARY",
        }
    }

    /// Render as a [`RegValue`] matching `reg query` conventions.
    pub fn to_reg_value(&self, name: &str) -> RegValue {
        let data = match self {
            Self::Dword(n) => format!("0x{n:x}"),
            Self::Qword(n) => format!("0x{n:x}"),
            Self::Sz(s) | Self::ExpandSz(s) => s.clone(),
            Self::MultiSz(parts) => parts.join(r"\0"),
            Self::Binary(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        };
        RegValue {
            name: name.to_string(),
            kind: self.kind_str().to_string(),
            data,
        }
    }

    /// Format the `/d` argument passed to `reg.exe add`.
    pub fn reg_exe_data_arg(&self) -> String {
        match self {
            Self::Dword(n) => n.to_string(),
            Self::Qword(n) => n.to_string(),
            Self::Sz(s) | Self::ExpandSz(s) => s.clone(),
            Self::MultiSz(parts) => parts.join(r"\0"),
            Self::Binary(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }

    /// Whether a read-back [`RegValue`] matches both the registry type and
    /// semantic payload of `self`.
    pub fn matches_reg_value(&self, actual: &RegValue) -> bool {
        if !actual.kind.eq_ignore_ascii_case(self.kind_str()) {
            return false;
        }
        match self {
            Self::Dword(expected) => actual.number() == Some(u64::from(*expected)),
            Self::Qword(expected) => actual.number() == Some(*expected),
            Self::Sz(expected) | Self::ExpandSz(expected) => actual.data == *expected,
            Self::MultiSz(expected) => actual.data == expected.join(r"\0"),
            Self::Binary(expected) => {
                let hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
                actual.data.eq_ignore_ascii_case(&hex)
            }
        }
    }

    /// Short description for error reporting.
    fn describe(&self) -> String {
        match self {
            Self::Dword(n) => format!("REG_DWORD 0x{n:x}"),
            Self::Qword(n) => format!("REG_QWORD 0x{n:x}"),
            Self::Sz(s) => format!("REG_SZ '{s}'"),
            Self::ExpandSz(s) => format!("REG_EXPAND_SZ '{s}'"),
            Self::MultiSz(parts) => format!("REG_MULTI_SZ '{}'", parts.join(r"\0")),
            Self::Binary(b) => format!("REG_BINARY ({} bytes)", b.len()),
        }
    }
}

/// Which value inside a key an operation targets: a named value or the unnamed
/// `(Default)` value (`/ve` in `reg.exe`, `""` in Win32).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueTarget<'a> {
    Named(&'a str),
    Default,
}

impl ValueTarget<'_> {
    fn win32_name(&self) -> &str {
        match self {
            Self::Named(name) => name,
            Self::Default => "",
        }
    }

    fn owned_label(&self) -> Option<String> {
        match self {
            Self::Named(name) => Some((*name).to_string()),
            Self::Default => None,
        }
    }
}

/// Owned value target used inside batch transactional operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedValueTarget {
    Named(String),
    Default,
}

impl OwnedValueTarget {
    pub fn as_target(&self) -> ValueTarget<'_> {
        match self {
            Self::Named(name) => ValueTarget::Named(name.as_str()),
            Self::Default => ValueTarget::Default,
        }
    }
}

/// One write step in a transactional [`SafeRegistry::set_values_verified`] batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetValueOp {
    pub key: String,
    pub target: OwnedValueTarget,
    pub data: RegData,
    pub view: RegView,
}

impl SetValueOp {
    pub fn named(
        key: impl Into<String>,
        name: impl Into<String>,
        data: RegData,
        view: RegView,
    ) -> Self {
        Self {
            key: key.into(),
            target: OwnedValueTarget::Named(name.into()),
            data,
            view,
        }
    }

    pub fn default_value(key: impl Into<String>, data: RegData, view: RegView) -> Self {
        Self {
            key: key.into(),
            target: OwnedValueTarget::Default,
            data,
            view,
        }
    }
}

/// One value-deletion step in a transactional [`SafeRegistry::delete_values_verified`] batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteValueOp {
    pub key: String,
    pub name: String,
    pub view: RegView,
}

impl DeleteValueOp {
    pub fn new(key: impl Into<String>, name: impl Into<String>, view: RegView) -> Self {
        Self {
            key: key.into(),
            name: name.into(),
            view,
        }
    }
}

/// Pre-mutation backup specification enforced by [`SafeRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupSpec {
    /// Export the entire registry key (and subkeys) via [`RegBackupManager`].
    Key {
        key: String,
        view: RegView,
        description: String,
    },
    /// Export the key only if it currently exists; skip cleanly if absent.
    KeyIfExists {
        key: String,
        view: RegView,
        description: String,
    },
    /// Export a single named value into a single-value anchored `.reg` file.
    /// For `REG_DWORD`, formats UTF-16LE `.reg` bytes directly without
    /// invoking `reg.exe`.
    Value {
        key: String,
        name: String,
        view: RegView,
        description: String,
    },
    /// Back up `name` as a single value if it exists; otherwise back up `key`
    /// if `key` exists.
    ValueOrKey {
        key: String,
        name: String,
        view: RegView,
        description: String,
    },
}

impl BackupSpec {
    pub fn key(key: impl Into<String>, view: RegView, description: impl Into<String>) -> Self {
        Self::Key {
            key: key.into(),
            view,
            description: description.into(),
        }
    }

    pub fn key_if_exists(
        key: impl Into<String>,
        view: RegView,
        description: impl Into<String>,
    ) -> Self {
        Self::KeyIfExists {
            key: key.into(),
            view,
            description: description.into(),
        }
    }

    pub fn value(
        key: impl Into<String>,
        name: impl Into<String>,
        view: RegView,
        description: impl Into<String>,
    ) -> Self {
        Self::Value {
            key: key.into(),
            name: name.into(),
            view,
            description: description.into(),
        }
    }

    pub fn value_or_key(
        key: impl Into<String>,
        name: impl Into<String>,
        view: RegView,
        description: impl Into<String>,
    ) -> Self {
        Self::ValueOrKey {
            key: key.into(),
            name: name.into(),
            view,
            description: description.into(),
        }
    }

    fn key_label(&self) -> String {
        match self {
            Self::Key { key, .. } | Self::KeyIfExists { key, .. } => key.clone(),
            Self::Value { key, name, .. } | Self::ValueOrKey { key, name, .. } => {
                format!(r"{key}\{name}")
            }
        }
    }
}

/// Structured error returned by transactional [`SafeRegistry`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// Pre-mutation backup failed; ZERO mutations were performed.
    BackupFailed { target: String, reason: String },
    /// Reading the registry failed.
    ReadFailed { target: String, reason: String },
    /// Writing a value failed.
    WriteFailed {
        key: String,
        value: Option<String>,
        reason: String,
    },
    /// Deleting a value or key failed.
    DeleteFailed {
        key: String,
        value: Option<String>,
        reason: String,
    },
    /// Mutation succeeded, but reading back for verification failed.
    VerifyReadFailed {
        key: String,
        value: Option<String>,
        reason: String,
    },
    /// Mutation succeeded, but read-back did not match expected value/type.
    VerifyMismatch {
        key: String,
        value: Option<String>,
        expected: String,
        actual: String,
    },
    /// Deletion succeeded, but read-back still observed the key or value present.
    StillPresent { key: String, value: Option<String> },
    /// External mutation closure failed after backups succeeded.
    MutationFailed { reason: String },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackupFailed { target, reason } => write!(
                f,
                "Aborted: the registry backup of '{target}' failed ({reason}). Nothing was changed."
            ),
            Self::ReadFailed { target, reason } => {
                write!(f, "Could not read '{target}': {reason}")
            }
            Self::WriteFailed { key, value, reason } => match value {
                Some(name) => write!(f, "Could not write {key}\\{name}: {reason}"),
                None => write!(f, "Could not write {key}\\(Default): {reason}"),
            },
            Self::DeleteFailed { key, value, reason } => match value {
                Some(name) => write!(f, "Could not delete {key}\\{name}: {reason}"),
                None => write!(f, "Could not delete {key}: {reason}"),
            },
            Self::VerifyReadFailed { key, value, reason } => match value {
                Some(name) => write!(
                    f,
                    "Updated {key}\\{name}, but could not read it back to verify ({reason})."
                ),
                None => write!(
                    f,
                    "Updated {key}, but could not read it back to verify ({reason})."
                ),
            },
            Self::VerifyMismatch {
                key,
                value,
                expected,
                actual,
            } => match value {
                Some(name) => write!(
                    f,
                    "{key}\\{name} was set to {expected} but reads back as {actual}."
                ),
                None => write!(
                    f,
                    "{key}\\(Default) was set to {expected} but reads back as {actual}."
                ),
            },
            Self::StillPresent { key, value } => match value {
                Some(name) => write!(
                    f,
                    "{key}\\{name} was deleted but is still present on read-back."
                ),
                None => write!(f, "{key} was deleted but is still present on read-back."),
            },
            Self::MutationFailed { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for RegistryError {}

// ---------------------------------------------------------------------------
// Parsing & `reg.exe` helpers
// ---------------------------------------------------------------------------

/// Parse the output of `reg query <key> [/v name] [/s]`.
pub fn parse_reg_query(output: &str) -> Vec<RegKeyValues> {
    let mut keys: Vec<RegKeyValues> = Vec::new();
    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("HKEY_") {
            keys.push(RegKeyValues {
                key: line.trim().to_string(),
                values: Vec::new(),
            });
            continue;
        }
        let Some(body) = line.strip_prefix("    ") else {
            continue;
        };
        // `<name>    REG_<TYPE>    <data>`; the data may be empty.
        let Some(type_at) = body.find("    REG_") else {
            continue;
        };
        let name = body[..type_at].to_string();
        let rest = &body[type_at + 4..];
        let (kind, data) = match rest.find("    ") {
            Some(end) => (&rest[..end], &rest[end + 4..]),
            None => (rest, ""),
        };
        if let Some(key) = keys.last_mut() {
            key.values.push(RegValue {
                name,
                kind: kind.trim().to_string(),
                data: data.to_string(),
            });
        }
    }
    keys
}

/// Whether `reg.exe` exit code 1 output indicates an access, policy lock,
/// syntax, or corruption failure rather than a missing key/value.
///
/// `reg.exe` uses exit code 1 for every error (missing key, access denied,
/// `DisableRegistryTools` policy refusal, invalid syntax, corrupt hive).
/// Fatal errors must propagate as `Err` ("not checked", never silently
/// "healthy" or "missing key").
pub(crate) fn is_reg_fatal_error(output: &str) -> bool {
    let lower = output.to_lowercase();
    const PATTERNS: &[&str] = &[
        "access is denied",
        "access denied",
        "error accessing the registry",
        "fehler beim zugriff",
        "zugriff verweigert",
        "zugriff wurde verweigert",
        "accès refusé",
        "acceso denegado",
        "accesso negato",
        "acesso negado",
        "odmowa dostępu",
        "toegang geweigerd",
        "отказано в доступе",
        "アクセスが拒否されました",
        "拒绝访问",
        "액세스가 거부",
        // DisableRegistryTools policy: `reg.exe` exits 1 with
        // "ERROR: Registry editing has been disabled by your administrator."
        // (or its localized MUI equivalent).
        "registry editing has been disabled",
        "disabled by your administrator",
        "bearbeiten der registrierung",
        "administrator deaktiviert",
        "modification du registre",
        "désactivée par votre administrateur",
        "modificación del registro",
        "administrador ha deshabilitado",
        "modifica del registro",
        "disabilitata dall'amministratore",
        "edição do registro",
        "edição do registo",
        "desativada pelo administrador",
        "edycja rejestru",
        "wyłączona przez administratora",
        "bewerken van het register",
        "door de beheerder uitgeschakeld",
        "редактирование реестра",
        "запрещено администратором",
        "редагування реєстру",
        "заборонено адміністратором",
        "レジストリ編集",
        "管理者によって使用不可",
        "注册表编辑",
        "已被管理员禁用",
        "登錄編輯",
        "系統管理員已停用",
        "레지스트리 편집",
        "관리자가 레지스트리",
        "kayıt defteri düzenleme",
        "úpravy registru",
        "registerredigering",
        "invalid syntax",
        "ungültige syntax",
        "invalid key name",
        "ungültiger schlüsselname",
        "invalid parameter",
        "ungültiger parameter",
        "the parameter is incorrect",
        "corrupt",
        "beschädigt",
        "out of memory",
        "not enough storage",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// The values of `key` (and of every subkey, with `recursive`), or `None`
/// when the key does not exist, queried via `reg.exe`.
pub async fn query(
    runner: &dyn CommandRunner,
    key: &str,
    recursive: bool,
) -> Result<Option<Vec<RegKeyValues>>, String> {
    query_with_view(runner, key, RegView::Default, recursive).await
}

async fn query_with_view(
    runner: &dyn CommandRunner,
    key: &str,
    view: RegView,
    recursive: bool,
) -> Result<Option<Vec<RegKeyValues>>, String> {
    let mut args = vec!["query", key];
    if recursive {
        args.push("/s");
    }
    if view == RegView::Wow64_32 {
        args.push("/reg:32");
    }
    let out = runner
        .run("reg.exe", &args, Duration::from_secs(10))
        .await?;
    match out.exit_code {
        Some(0) => Ok(Some(parse_reg_query(&out.stdout))),
        Some(1) if !is_reg_fatal_error(&out.stderr) && !is_reg_fatal_error(&out.stdout) => Ok(None),
        code => Err(format!(
            "reg query {key} failed (exit code {code:?}): {}",
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        )),
    }
}

/// The value `name` of `key`, or `None` when the key or the value does not
/// exist, queried via `reg.exe`.
pub async fn query_value(
    runner: &dyn CommandRunner,
    key: &str,
    name: &str,
) -> Result<Option<RegValue>, String> {
    query_value_with_view(runner, key, name, RegView::Default).await
}

async fn query_value_with_view(
    runner: &dyn CommandRunner,
    key: &str,
    name: &str,
    view: RegView,
) -> Result<Option<RegValue>, String> {
    let mut args = vec!["query", key, "/v", name];
    if view == RegView::Wow64_32 {
        args.push("/reg:32");
    }
    let out = runner
        .run("reg.exe", &args, Duration::from_secs(10))
        .await?;
    match out.exit_code {
        Some(0) => Ok(find(&parse_reg_query(&out.stdout), key, name).cloned()),
        Some(1) if !is_reg_fatal_error(&out.stderr) && !is_reg_fatal_error(&out.stdout) => Ok(None),
        code => Err(format!(
            "reg query {key} /v {name} failed (exit code {code:?}): {}",
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        )),
    }
}

async fn query_default_value_with_view(
    runner: &dyn CommandRunner,
    key: &str,
    view: RegView,
) -> Result<Option<Option<RegValue>>, String> {
    let mut args = vec!["query", key, "/ve"];
    if view == RegView::Wow64_32 {
        args.push("/reg:32");
    }
    let out = runner
        .run("reg.exe", &args, Duration::from_secs(10))
        .await?;
    match out.exit_code {
        Some(0) => {
            let parsed = parse_reg_query(&out.stdout);
            let wanted = expand_hive(key);
            let found_key = parsed
                .into_iter()
                .find(|k| expand_hive(&k.key).eq_ignore_ascii_case(&wanted));
            let Some(k) = found_key else {
                return Err(format!(
                    "reg query {key} /ve succeeded but returned no matching key"
                ));
            };
            Ok(Some(k.values.into_iter().next()))
        }
        Some(1) if !is_reg_fatal_error(&out.stderr) && !is_reg_fatal_error(&out.stdout) => Ok(None),
        code => Err(format!(
            "reg query {key} /ve failed (exit code {code:?}): {}",
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        )),
    }
}

fn parse_hive_and_subkey(path: &str) -> Result<(winreg::HKEY, &str), String> {
    use winreg::enums::{
        HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
    };

    let trimmed = path.trim_end_matches('\\');
    let (hive, subkey) = trimmed.split_once('\\').unwrap_or((trimmed, ""));
    let root = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        "HKCC" | "HKEY_CURRENT_CONFIG" => HKEY_CURRENT_CONFIG,
        _ => return Err(format!("{path} is in no registry hive WinMedic reads")),
    };
    Ok((root, subkey))
}

fn win32_view_flags(view: RegView) -> u32 {
    use winreg::enums::{KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    match view {
        RegView::Default => 0,
        RegView::Wow64_64 => KEY_WOW64_64KEY,
        RegView::Wow64_32 => KEY_WOW64_32KEY,
    }
}

/// Convert a raw Win32 [`winreg::RegValue`] to our language-neutral [`RegValue`].
fn decode_winreg_value(name: String, raw: &winreg::RegValue) -> Result<RegValue, String> {
    use winreg::enums::RegType::{
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
    };
    use winreg::types::FromRegValue;

    let (kind, data) = match &raw.vtype {
        REG_DWORD => {
            let bytes = <[u8; 4]>::try_from(raw.bytes.as_ref())
                .map_err(|_| format!("{name} is not a 4-byte REG_DWORD"))?;
            let num = u32::from_le_bytes(bytes);
            ("REG_DWORD".to_string(), format!("0x{num:x}"))
        }
        REG_QWORD => {
            let bytes = <[u8; 8]>::try_from(raw.bytes.as_ref())
                .map_err(|_| format!("{name} is not an 8-byte REG_QWORD"))?;
            let num = u64::from_le_bytes(bytes);
            ("REG_QWORD".to_string(), format!("0x{num:x}"))
        }
        REG_SZ => (
            "REG_SZ".to_string(),
            String::from_reg_value(raw).unwrap_or_default(),
        ),
        REG_EXPAND_SZ => (
            "REG_EXPAND_SZ".to_string(),
            String::from_reg_value(raw).unwrap_or_default(),
        ),
        REG_MULTI_SZ => (
            "REG_MULTI_SZ".to_string(),
            Vec::<String>::from_reg_value(raw)
                .map(|parts| parts.join(r"\0"))
                .unwrap_or_default(),
        ),
        REG_BINARY => {
            let hex: String = raw.bytes.iter().map(|b| format!("{b:02x}")).collect();
            ("REG_BINARY".to_string(), hex)
        }
        other => (format!("{other:?}"), String::new()),
    };
    Ok(RegValue { name, kind, data })
}

/// Read one named value from an open [`winreg::RegKey`] with lossless UTF-16
/// fidelity, returning `Ok(None)` when the value does not exist.
#[cfg(test)]
pub(crate) fn read_value_from_regkey(
    key: &winreg::RegKey,
    value_name: &str,
) -> Result<Option<RegValue>, String> {
    match key.get_raw_value(value_name) {
        Ok(raw) => decode_winreg_value(value_name.to_string(), &raw).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{value_name} could not be read: {e}")),
    }
}

/// Enumerate all values from an open [`winreg::RegKey`] with lossless UTF-16
/// fidelity.
#[cfg(test)]
pub(crate) fn read_all_values_from_regkey(key: &winreg::RegKey) -> Vec<RegValue> {
    key.enum_values()
        .flatten()
        .filter_map(|(name, raw)| decode_winreg_value(name, &raw).ok())
        .collect()
}

fn encode_winreg_value(data: &RegData) -> winreg::RegValue<'_> {
    use winreg::enums::RegType::{
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
    };

    match data {
        RegData::Dword(n) => winreg::RegValue {
            bytes: n.to_le_bytes().to_vec().into(),
            vtype: REG_DWORD,
        },
        RegData::Qword(n) => winreg::RegValue {
            bytes: n.to_le_bytes().to_vec().into(),
            vtype: REG_QWORD,
        },
        RegData::Sz(s) => {
            let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.extend_from_slice(&[0, 0]);
            winreg::RegValue {
                bytes: bytes.into(),
                vtype: REG_SZ,
            }
        }
        RegData::ExpandSz(s) => {
            let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.extend_from_slice(&[0, 0]);
            winreg::RegValue {
                bytes: bytes.into(),
                vtype: REG_EXPAND_SZ,
            }
        }
        RegData::MultiSz(parts) => {
            let mut bytes = Vec::new();
            for part in parts {
                if !part.is_empty() {
                    bytes.extend(part.encode_utf16().flat_map(u16::to_le_bytes));
                    bytes.extend_from_slice(&[0, 0]);
                }
            }
            if bytes.is_empty() {
                bytes.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                bytes.extend_from_slice(&[0, 0]);
            }
            winreg::RegValue {
                bytes: bytes.into(),
                vtype: REG_MULTI_SZ,
            }
        }
        RegData::Binary(b) => winreg::RegValue {
            bytes: b.clone().into(),
            vtype: REG_BINARY,
        },
    }
}

fn read_string_values_win32(path: &str, view: RegView) -> Result<Vec<RegValue>, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    match winreg::RegKey::predef(root)
        .open_subkey_with_flags(subkey, KEY_READ | win32_view_flags(view))
    {
        Ok(key) => Ok(string_values_of(&key)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{path} could not be read: {e}")),
    }
}

fn delete_value_from_key(key: &winreg::RegKey, name: &str) -> std::io::Result<bool> {
    match key.delete_value(name) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn read_value_win32(
    path: &str,
    target: ValueTarget<'_>,
    view: RegView,
) -> Result<Option<RegValue>, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    let key = match winreg::RegKey::predef(root)
        .open_subkey_with_flags(subkey, KEY_READ | win32_view_flags(view))
    {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{path} could not be read: {e}")),
    };
    let name = target.win32_name();
    match key.get_raw_value(name) {
        Ok(raw) => decode_winreg_value(name.to_string(), &raw).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{path}\\{name} could not be read: {e}")),
    }
}

fn read_default_value_state_win32(
    path: &str,
    view: RegView,
) -> Result<Option<Option<RegValue>>, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    let key = match winreg::RegKey::predef(root)
        .open_subkey_with_flags(subkey, KEY_READ | win32_view_flags(view))
    {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{path} could not be read: {e}")),
    };
    match key.get_raw_value("") {
        Ok(raw) => decode_winreg_value(String::new(), &raw).map(|v| Some(Some(v))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Some(None)),
        Err(e) => Err(format!("{path}\\(Default) could not be read: {e}")),
    }
}

/// Collect the values of `key` and, when `recursive`, of every key below it.
///
/// A value or subkey that cannot be read fails the whole query: a tree with
/// parts silently left out would let a check report a clean result it never
/// established. Only a subkey deleted since it was listed is skipped.
fn collect_key_win32(
    key: &winreg::RegKey,
    full_path: String,
    view_flags: u32,
    recursive: bool,
    out: &mut Vec<RegKeyValues>,
) -> Result<(), String> {
    use winreg::enums::KEY_READ;

    let mut values = Vec::new();
    for entry in key.enum_values() {
        let (name, raw) =
            entry.map_err(|e| format!("a value of {full_path} could not be read: {e}"))?;
        values.push(
            decode_winreg_value(name, &raw)
                .map_err(|e| format!("a value of {full_path} could not be read: {e}"))?,
        );
    }
    out.push(RegKeyValues {
        key: full_path.clone(),
        values,
    });
    if !recursive {
        return Ok(());
    }
    for subname in key.enum_keys() {
        let subname =
            subname.map_err(|e| format!("the subkeys of {full_path} could not be listed: {e}"))?;
        let sub_path = format!(r"{full_path}\{subname}");
        match key.open_subkey_with_flags(&subname, KEY_READ | view_flags) {
            Ok(subkey) => collect_key_win32(&subkey, sub_path, view_flags, true, out)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{sub_path} could not be read: {e}")),
        }
    }
    Ok(())
}

fn query_key_win32(
    path: &str,
    view: RegView,
    recursive: bool,
) -> Result<Option<Vec<RegKeyValues>>, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    let view_flags = win32_view_flags(view);
    let key =
        match winreg::RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ | view_flags) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{path} could not be read: {e}")),
        };
    let mut out = Vec::new();
    collect_key_win32(
        &key,
        expand_hive(path.trim_end_matches('\\')),
        view_flags,
        recursive,
        &mut out,
    )?;
    Ok(Some(out))
}

fn set_value_win32(
    path: &str,
    target: ValueTarget<'_>,
    data: &RegData,
    view: RegView,
) -> Result<(), String> {
    use winreg::enums::KEY_SET_VALUE;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    let (key, _) = winreg::RegKey::predef(root)
        .create_subkey_with_flags(subkey, KEY_SET_VALUE | win32_view_flags(view))
        .map_err(|e| format!("{path} could not be opened for writing: {e}"))?;
    let encoded = encode_winreg_value(data);
    let name = target.win32_name();
    key.set_raw_value(name, &encoded)
        .map_err(|e| format!("{path}\\{name} could not be written: {e}"))
}

fn delete_value_win32(path: &str, target: ValueTarget<'_>, view: RegView) -> Result<bool, String> {
    use winreg::enums::KEY_SET_VALUE;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    let key = match winreg::RegKey::predef(root)
        .open_subkey_with_flags(subkey, KEY_SET_VALUE | win32_view_flags(view))
    {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{path} could not be opened for writing: {e}")),
    };
    let name = target.win32_name();
    delete_value_from_key(&key, name)
        .map_err(|e| format!("{path}\\{name} could not be deleted: {e}"))
}

/// Delete `parent\leaf` and every key below it, deepest first.
///
/// `RegDeleteKeyExW` needs no more than DELETE on each key, as `reg delete`
/// does. `RegDeleteTreeW` (`RegKey::delete_subkey_all`) also empties the key
/// first, which fails on a key that denies KEY_SET_VALUE, such as an
/// Explorer `UserChoice`.
fn delete_key_tree(parent: &winreg::RegKey, leaf: &str, view_flags: u32) -> std::io::Result<()> {
    use winreg::enums::{KEY_READ, REG_OPTION_OPEN_LINK};

    // The link itself, not the key it leads to, whose subkeys must stay.
    match parent.open_subkey_with_options_flags(leaf, REG_OPTION_OPEN_LINK, KEY_READ | view_flags) {
        Ok(key) => {
            for name in key.enum_keys().collect::<std::io::Result<Vec<_>>>()? {
                match delete_key_tree(&key, &name, view_flags) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
        // Not readable is not undeletable; with keys below it, Windows refuses.
        Err(_) => {}
    }
    parent.delete_subkey_with_flags(leaf, view_flags)
}

fn delete_key_win32(path: &str, view: RegView) -> Result<bool, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    if subkey.is_empty() {
        return Err(format!("Refusing to delete root hive '{path}'"));
    }
    let view_flags = win32_view_flags(view);
    let (parent_subkey, leaf) = match subkey.rsplit_once('\\') {
        Some((p, l)) => (Some(p), l),
        None => (None, subkey),
    };
    let parent = match parent_subkey {
        Some(p) => {
            match winreg::RegKey::predef(root).open_subkey_with_flags(p, KEY_READ | view_flags) {
                Ok(k) => k,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(format!("{path} parent could not be opened: {e}")),
            }
        }
        None => winreg::RegKey::predef(root),
    };
    match delete_key_tree(&parent, leaf, view_flags) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{path} could not be deleted: {e}")),
    }
}

fn read_clsid_pairs_win32() -> Result<Vec<(String, String)>, String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

    let mut pairs = Vec::new();
    let roots = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID"),
        (HKEY_CURRENT_USER, r"Software\Classes\CLSID"),
    ];
    for (hive, subkey) in roots {
        let clsid_root = match RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Could not open {subkey}: {e}")),
        };
        for name in clsid_root.enum_keys().flatten() {
            if !name.starts_with('{') {
                continue;
            }
            let Ok(inproc) =
                clsid_root.open_subkey_with_flags(format!(r"{name}\InprocServer32"), KEY_READ)
            else {
                continue;
            };
            if let Ok(default_val) = inproc.get_value::<String, _>("") {
                pairs.push((name, default_val));
            }
        }
    }
    Ok(pairs)
}

/// Format a single `REG_DWORD` value as a UTF-16LE `.reg` backup file (with
/// BOM), identical to `reg export` output, without invoking `reg.exe`.
pub(crate) fn format_dword_reg_export(key_path: &str, value_name: &str, value: u32) -> Vec<u8> {
    let expanded = expand_hive(key_path);
    let escaped = escape_reg_text(value_name);
    let text = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{expanded}]\r\n\"{escaped}\"=dword:{value:08x}\r\n\r\n"
    );
    utf16le_bom(&text)
}

fn escape_reg_text(raw: &str) -> String {
    raw.replace('\\', r"\\").replace('"', r#"\""#)
}

fn utf16le_bom(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn format_reg_data_line(name: Option<&str>, data: &RegData) -> String {
    let lhs = match name {
        Some(n) => format!("\"{}\"", escape_reg_text(n)),
        None => "@".to_string(),
    };
    let rhs = match data {
        RegData::Dword(n) => format!("dword:{n:08x}"),
        RegData::Qword(n) => format!("hex(b):{}", format_hex_bytes(&n.to_le_bytes())),
        RegData::Sz(s) => format!("\"{}\"", escape_reg_text(s)),
        RegData::ExpandSz(s) => {
            let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.extend_from_slice(&[0, 0]);
            format!("hex(2):{}", format_hex_bytes(&bytes))
        }
        RegData::MultiSz(parts) => {
            let mut bytes = Vec::new();
            for p in parts {
                if !p.is_empty() {
                    bytes.extend(p.encode_utf16().flat_map(u16::to_le_bytes));
                    bytes.extend_from_slice(&[0, 0]);
                }
            }
            if bytes.is_empty() {
                bytes.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                bytes.extend_from_slice(&[0, 0]);
            }
            format!("hex(7):{}", format_hex_bytes(&bytes))
        }
        RegData::Binary(b) => format!("hex:{}", format_hex_bytes(b)),
    };
    format!("{lhs}={rhs}")
}

/// The named string values directly under `key`, as [`read_string_values_win32`]
/// returns them.
fn string_values_of(key: &winreg::RegKey) -> Vec<RegValue> {
    use winreg::enums::RegType::{REG_EXPAND_SZ, REG_SZ};
    use winreg::types::FromRegValue;

    key.enum_values()
        .flatten()
        .filter_map(|(name, value)| {
            let kind = match value.vtype {
                REG_SZ => "REG_SZ",
                REG_EXPAND_SZ => "REG_EXPAND_SZ",
                _ => return None,
            };
            if name.is_empty() {
                return None;
            }
            Some(RegValue {
                name,
                kind: kind.to_string(),
                data: String::from_reg_value(&value).ok()?,
            })
        })
        .collect()
}

/// The value `name` under exactly `key` among `keys`.
pub fn find<'a>(keys: &'a [RegKeyValues], key: &str, name: &str) -> Option<&'a RegValue> {
    let wanted = expand_hive(key);
    keys.iter()
        .find(|k| expand_hive(&k.key).eq_ignore_ascii_case(&wanted))
        .and_then(|k| k.value(name))
}

/// `reg` accepts `HKLM\...` but prints `HKEY_LOCAL_MACHINE\...`.
pub(crate) fn expand_hive(key: &str) -> String {
    let trimmed = key.trim_end_matches('\\');
    for (short, long) in [
        ("HKLM\\", "HKEY_LOCAL_MACHINE\\"),
        ("HKCU\\", "HKEY_CURRENT_USER\\"),
        ("HKCR\\", "HKEY_CLASSES_ROOT\\"),
        ("HKU\\", "HKEY_USERS\\"),
        ("HKCC\\", "HKEY_CURRENT_CONFIG\\"),
    ] {
        if trimmed
            .get(..short.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(short))
        {
            return format!("{long}{}", &trimmed[short.len()..]);
        }
    }
    trimmed.to_string()
}

/// Resolve `key` under `view`, applying Windows WOW64 redirection when
/// `view == RegView::Wow64_32` targets `HKLM\SOFTWARE\...`.
pub(crate) fn resolve_view_path(key: &str, view: RegView) -> String {
    let expanded = expand_hive(key);
    if view != RegView::Wow64_32 {
        return expanded;
    }
    const HKLM_SOFTWARE: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\";
    const WOW64_PREFIX: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\";
    if expanded
        .get(..WOW64_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(WOW64_PREFIX))
        || expanded.eq_ignore_ascii_case(r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node")
    {
        return expanded;
    }
    if expanded
        .get(..HKLM_SOFTWARE.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(HKLM_SOFTWARE))
    {
        return format!(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\{}",
            &expanded[HKLM_SOFTWARE.len()..]
        );
    }
    expanded
}

/// Canonical backup/export key path for `view`: preserves the caller's spelling
/// for native views (`Default` / `Wow64_64`) and resolves `HKLM\SOFTWARE\...`
/// to `HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\...` for `Wow64_32` so `.reg`
/// exports, backup anchors, and 64-bit `reg import` rollbacks all target the
/// 32-bit hive unambiguously.
pub(crate) fn canonical_key_for_view(key: &str, view: RegView) -> String {
    if view == RegView::Wow64_32 {
        resolve_view_path(key, view)
    } else {
        key.trim_end_matches('\\').to_string()
    }
}

/// Whether the policy "Do not include drivers with Windows Updates" is enabled
/// under [`WU_POLICY_KEY`] (`ExcludeWUDriversInQualityUpdate == 1`).
pub fn drivers_excluded_from_updates(wu: &[RegKeyValues]) -> bool {
    find(wu, WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate").and_then(|v| v.number()) == Some(1)
}

// ---------------------------------------------------------------------------
// Single Registry Seam (`RegistryStore`) + Two Adapters
// ---------------------------------------------------------------------------

/// The single registry backend seam backing [`SafeRegistry`].
///
/// Implemented by exactly two adapters:
/// 1. [`WindowsRegistryStore`] (live Win32 + `reg.exe` adapter, plus runner-only
///    compatibility mode for `MockCommandRunner` tests)
/// 2. [`InMemoryRegistryStore`] (pure in-memory test adapter)
#[async_trait::async_trait]
pub trait RegistryStore: Send + Sync {
    /// Read a key (and optionally all subkeys), or `Ok(None)` when absent.
    async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, String>;

    /// Read one named value or the unnamed `(Default)` value, or `Ok(None)`
    /// when the key or value does not exist.
    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String>;

    /// Read the unnamed `(Default)` value while distinguishing a missing key
    /// (`Ok(None)`) from an existing key without a default value
    /// (`Ok(Some(None))`) and a set default value (`Ok(Some(Some(val)))`).
    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String>;

    /// Read all named `REG_SZ` / `REG_EXPAND_SZ` values directly under `key`
    /// with lossless UTF-16 fidelity (skipping the unnamed default value).
    /// Returns an empty `Vec` when the key does not exist.
    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String>;

    /// Create `key` if needed and write `data` to `target`.
    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String>;

    /// Delete `target` under `key`. Returns `Ok(true)` if deleted or
    /// `Ok(false)` if the key or value was already absent.
    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String>;

    /// Recursively delete `key`. Returns `Ok(true)` if deleted or `Ok(false)`
    /// if already absent.
    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String>;

    /// Export `key` and its subkeys as a UTF-16LE `Windows Registry Editor
    /// Version 5.00` `.reg` file at `dest_file`.
    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String>;

    /// Enumerate `(clsid, InprocServer32 default value)` pairs matching
    /// `dll_name` across `HKLM\SOFTWARE\Classes\CLSID` and
    /// `HKCU\Software\Classes\CLSID`.
    async fn find_clsid_inproc_servers(
        &self,
        dll_name: &str,
    ) -> Result<Vec<(String, String)>, String>;

    /// Whether this adapter accesses the live Windows host registry directly.
    fn is_live_host(&self) -> bool {
        false
    }

    /// Whether this adapter supports direct API access that bypasses `reg.exe`
    /// (true on live Win32 and in-memory test stores; false when routing
    /// purely through a mocked `CommandRunner`).
    fn supports_direct_api(&self) -> bool {
        false
    }
}

/// Adapter 1: Production Win32 (`winreg`) + `reg.exe` [`RegistryStore`].
///
/// - [`Self::live`] uses direct Win32 UTF-16 APIs with WOW64 flags (bypassing
///   `reg.exe` console code-page mangling and `DisableRegistryTools` policy
///   locks) and `reg.exe export` for full key backups.
/// - [`Self::via_runner`] routes every operation through `runner` (`reg.exe`)
///   with zero host Win32 registry access, preserving compatibility with
///   `MockCommandRunner` tests.
pub struct WindowsRegistryStore {
    runner: Arc<dyn CommandRunner>,
    use_win32: bool,
}

impl WindowsRegistryStore {
    /// Live production adapter backed by Win32 (`winreg`) and `runner`.
    pub fn live(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            use_win32: true,
        }
    }

    /// Runner-only adapter routing every call through `runner` (`reg.exe`),
    /// never touching host Win32 registry APIs.
    pub fn via_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            use_win32: false,
        }
    }
}

#[async_trait::async_trait]
impl RegistryStore for WindowsRegistryStore {
    async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            return tokio::task::spawn_blocking(move || {
                query_key_win32(&owned_key, view, recursive)
            })
            .await
            .map_err(|e| format!("Registry key query task failed: {e}"))?;
        }
        query_with_view(&*self.runner, key, view, recursive).await
    }

    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            let owned_target = match target {
                ValueTarget::Named(name) => OwnedValueTarget::Named(name.to_string()),
                ValueTarget::Default => OwnedValueTarget::Default,
            };
            return tokio::task::spawn_blocking(move || {
                read_value_win32(&owned_key, owned_target.as_target(), view)
            })
            .await
            .map_err(|e| format!("Registry value read task failed: {e}"))?;
        }
        match target {
            ValueTarget::Named(name) => query_value_with_view(&*self.runner, key, name, view).await,
            ValueTarget::Default => Ok(query_default_value_with_view(&*self.runner, key, view)
                .await?
                .flatten()),
        }
    }

    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            return tokio::task::spawn_blocking(move || {
                read_default_value_state_win32(&owned_key, view)
            })
            .await
            .map_err(|e| format!("Registry default value read task failed: {e}"))?;
        }
        query_default_value_with_view(&*self.runner, key, view).await
    }

    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            return tokio::task::spawn_blocking(move || read_string_values_win32(&owned_key, view))
                .await
                .map_err(|e| format!("Registry string values read task failed: {e}"))?;
        }
        let keys = query_with_view(&*self.runner, key, view, false)
            .await?
            .unwrap_or_default();
        Ok(keys.into_iter().flat_map(|k| k.values).collect())
    }

    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            let owned_target = match target {
                ValueTarget::Named(name) => OwnedValueTarget::Named(name.to_string()),
                ValueTarget::Default => OwnedValueTarget::Default,
            };
            let owned_data = data.clone();
            return tokio::task::spawn_blocking(move || {
                set_value_win32(&owned_key, owned_target.as_target(), &owned_data, view)
            })
            .await
            .map_err(|e| format!("Registry write task failed: {e}"))?;
        }

        let data_arg = data.reg_exe_data_arg();
        let mut args: Vec<&str> = vec!["add", key];
        match target {
            ValueTarget::Named(name) => {
                args.push("/v");
                args.push(name);
            }
            ValueTarget::Default => args.push("/ve"),
        }
        args.extend(["/t", data.kind_str(), "/d", &data_arg, "/f"]);
        if view == RegView::Wow64_32 {
            args.push("/reg:32");
        }
        let out = self
            .runner
            .run("reg.exe", &args, Duration::from_secs(10))
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "reg add failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }
        Ok(())
    }

    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            let owned_target = match target {
                ValueTarget::Named(name) => OwnedValueTarget::Named(name.to_string()),
                ValueTarget::Default => OwnedValueTarget::Default,
            };
            return tokio::task::spawn_blocking(move || {
                delete_value_win32(&owned_key, owned_target.as_target(), view)
            })
            .await
            .map_err(|e| format!("Registry delete value task failed: {e}"))?;
        }

        let mut args: Vec<&str> = vec!["delete", key];
        match target {
            ValueTarget::Named(name) => {
                args.push("/v");
                args.push(name);
            }
            ValueTarget::Default => args.push("/ve"),
        }
        args.push("/f");
        if view == RegView::Wow64_32 {
            args.push("/reg:32");
        }
        let out = self
            .runner
            .run("reg.exe", &args, Duration::from_secs(10))
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "reg delete failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }
        Ok(true)
    }

    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String> {
        if self.use_win32 {
            let owned_key = key.to_string();
            return tokio::task::spawn_blocking(move || delete_key_win32(&owned_key, view))
                .await
                .map_err(|e| format!("Registry delete key task failed: {e}"))?;
        }

        let mut args = vec!["delete", key, "/f"];
        if view == RegView::Wow64_32 {
            args.push("/reg:32");
        }
        let out = self
            .runner
            .run("reg.exe", &args, Duration::from_secs(10))
            .await?;
        if !out.success {
            let detail = [out.stderr.trim(), out.stdout.trim()].join(" ");
            return Err(format!(
                "reg delete failed (exit code {:?}): {}",
                out.exit_code,
                detail.trim()
            ));
        }
        Ok(true)
    }

    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String> {
        let export_key = canonical_key_for_view(key, view);
        let dest = dest_file.to_string_lossy().into_owned();
        let args = ["export", export_key.as_str(), dest.as_str(), "/y"];
        let output = self
            .runner
            .run("reg.exe", &args, Duration::from_secs(15))
            .await?;
        if !output.success {
            return Err(format!(
                "Registry export failed: {} ({})",
                output.stderr, output.stdout
            ));
        }
        Ok(())
    }

    async fn find_clsid_inproc_servers(
        &self,
        dll_name: &str,
    ) -> Result<Vec<(String, String)>, String> {
        if self.use_win32 {
            return tokio::task::spawn_blocking(read_clsid_pairs_win32)
                .await
                .map_err(|e| format!("CLSID enumeration failed: {e}"))?;
        }
        const CLSID_KEYS: [&str; 2] = [
            r"HKLM\SOFTWARE\Classes\CLSID",
            r"HKCU\Software\Classes\CLSID",
        ];
        let mut pairs = Vec::new();
        for root in CLSID_KEYS {
            let out = self
                .runner
                .run(
                    "reg.exe",
                    &["query", root, "/s", "/d", "/f", dll_name],
                    Duration::from_secs(60),
                )
                .await?;
            match out.exit_code {
                Some(0) => {
                    for key in parse_reg_query(&out.stdout) {
                        if !key.key.to_ascii_lowercase().ends_with("\\inprocserver32") {
                            continue;
                        }
                        let mut parts = key.key.rsplit('\\');
                        parts.next();
                        let Some(clsid) = parts.next().filter(|clsid| clsid.starts_with('{'))
                        else {
                            continue;
                        };
                        for value in key.values {
                            pairs.push((clsid.to_string(), value.data));
                        }
                    }
                }
                Some(1) if !is_reg_fatal_error(&out.stderr) && !is_reg_fatal_error(&out.stdout) => {
                }
                code => {
                    return Err(format!(
                        "reg query {root} /f {dll_name} failed (exit code {code:?}): {}",
                        out.stderr.trim()
                    ));
                }
            }
        }
        Ok(pairs)
    }

    fn is_live_host(&self) -> bool {
        self.use_win32
    }

    fn supports_direct_api(&self) -> bool {
        self.use_win32
    }
}

// ---------------------------------------------------------------------------
// Adapter 2: In-Memory Test Adapter (`InMemoryRegistryStore`)
// ---------------------------------------------------------------------------

/// Recorded write operation for test assertions on [`InMemoryRegistryStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedWrite {
    pub key: String,
    pub value: Option<String>,
    pub data: RegData,
    pub view: RegView,
}

/// Recorded delete operation for test assertions on [`InMemoryRegistryStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDelete {
    pub key: String,
    pub value: Option<String>,
    pub view: RegView,
}

#[derive(Debug, Default, Clone)]
struct StoredKey {
    /// Display-cased full expanded path (e.g. `HKEY_LOCAL_MACHINE\SOFTWARE\...`).
    display_path: String,
    /// Optional unnamed `(Default)` value.
    default_value: Option<RegData>,
    /// Lowercased value name -> `(display_name, data)`.
    values: BTreeMap<String, (String, RegData)>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    /// Lowercased resolved full path -> `StoredKey`.
    keys: BTreeMap<String, StoredKey>,
    read_errors: Vec<(String, String)>,
    write_errors: Vec<(String, String)>,
    delete_errors: Vec<(String, String)>,
    export_errors: Vec<(String, String)>,
    sticky_writes: Vec<(String, Option<String>)>,
    sticky_deletes: Vec<(String, Option<String>)>,
    verify_read_error: Option<String>,
    mutated_since_verify_arm: bool,
    writes: Vec<RecordedWrite>,
    deletes: Vec<RecordedDelete>,
    exports: Vec<String>,
    direct_api: bool,
}

/// Adapter 2: Pure in-memory [`RegistryStore`] for deterministic Zone A/B tests
/// with zero host registry or subprocess side effects.
#[derive(Clone)]
pub struct InMemoryRegistryStore {
    state: Arc<Mutex<InMemoryState>>,
}

impl Default for InMemoryRegistryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRegistryStore {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(InMemoryState {
                direct_api: true,
                ..InMemoryState::default()
            })),
        }
    }

    /// Control what [`RegistryStore::supports_direct_api`] returns (defaults to `true`).
    pub fn with_direct_api(self, enabled: bool) -> Self {
        self.state.lock().unwrap().direct_api = enabled;
        self
    }

    fn canonical_key(key: &str, view: RegView) -> (String, String) {
        let display = resolve_view_path(key, view);
        let lookup = display.to_lowercase();
        (lookup, display)
    }

    /// Create an empty key (and any missing ancestor keys) in `view`.
    pub fn create_key(&self, key: &str, view: RegView) {
        let mut st = self.state.lock().unwrap();
        let (lookup, display) = Self::canonical_key(key, view);
        st.keys.entry(lookup).or_insert_with(|| StoredKey {
            display_path: display,
            default_value: None,
            values: BTreeMap::new(),
        });
    }

    /// Insert or overwrite a named value in `view`.
    pub fn insert_value(&self, key: &str, name: &str, data: RegData, view: RegView) {
        let mut st = self.state.lock().unwrap();
        let (lookup, display) = Self::canonical_key(key, view);
        let entry = st.keys.entry(lookup).or_insert_with(|| StoredKey {
            display_path: display,
            default_value: None,
            values: BTreeMap::new(),
        });
        entry
            .values
            .insert(name.to_lowercase(), (name.to_string(), data));
    }

    /// Insert or overwrite the unnamed `(Default)` value in `view`.
    pub fn insert_default(&self, key: &str, data: RegData, view: RegView) {
        let mut st = self.state.lock().unwrap();
        let (lookup, display) = Self::canonical_key(key, view);
        let entry = st.keys.entry(lookup).or_insert_with(|| StoredKey {
            display_path: display,
            default_value: None,
            values: BTreeMap::new(),
        });
        entry.default_value = Some(data);
    }

    pub fn insert_dword(&self, key: &str, name: &str, value: u32) {
        self.insert_value(key, name, RegData::Dword(value), RegView::Default);
    }

    pub fn insert_dword_view(&self, key: &str, name: &str, value: u32, view: RegView) {
        self.insert_value(key, name, RegData::Dword(value), view);
    }

    pub fn insert_sz(&self, key: &str, name: &str, value: impl Into<String>) {
        self.insert_value(key, name, RegData::Sz(value.into()), RegView::Default);
    }

    pub fn insert_expand_sz(&self, key: &str, name: &str, value: impl Into<String>) {
        self.insert_value(key, name, RegData::ExpandSz(value.into()), RegView::Default);
    }

    pub fn insert_multi_sz(&self, key: &str, name: &str, values: Vec<String>) {
        self.insert_value(key, name, RegData::MultiSz(values), RegView::Default);
    }

    /// Synchronously inspect the current stored value in tests.
    pub fn get_value_sync(&self, key: &str, name: &str, view: RegView) -> Option<RegData> {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        st.keys
            .get(&lookup)
            .and_then(|k| k.values.get(&name.to_lowercase()))
            .map(|(_, d)| d.clone())
    }

    /// Synchronously inspect whether `key` exists in `view`.
    pub fn key_exists_sync(&self, key: &str, view: RegView) -> bool {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        st.keys.contains_key(&lookup)
    }

    /// Fault injection: fail reads whose resolved key contains `pattern` (case-insensitive).
    pub fn fail_reads_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .read_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    /// Fault injection: fail writes whose resolved key contains `pattern` (case-insensitive).
    pub fn fail_writes_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .write_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    /// Fault injection: fail deletes whose resolved key contains `pattern` (case-insensitive).
    pub fn fail_deletes_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .delete_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    /// Fault injection: fail exports whose resolved key contains `pattern` (case-insensitive).
    pub fn fail_exports_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .export_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    /// Fault injection: fail the next read after any write/delete to simulate a
    /// read-back verification I/O failure (`RegistryError::VerifyReadFailed`).
    pub fn fail_verify_read_after_mutation(&self, error: impl Into<String>) {
        let mut st = self.state.lock().unwrap();
        st.verify_read_error = Some(error.into());
        st.mutated_since_verify_arm = false;
    }

    /// Fault injection: accept writes to `(key, name)` with `Ok(())` without
    /// modifying stored data (simulates GPO / security software reverting the
    /// value -> `RegistryError::VerifyMismatch`).
    pub fn make_write_sticky(&self, key: &str, name: Option<&str>, view: RegView) {
        let (lookup, _) = Self::canonical_key(key, view);
        self.state
            .lock()
            .unwrap()
            .sticky_writes
            .push((lookup, name.map(str::to_lowercase)));
    }

    /// Fault injection: accept deletes of `(key, name)` (or the whole key when
    /// `name` is `None`) with `Ok(true)` without removing it ->
    /// `RegistryError::StillPresent`.
    pub fn make_delete_sticky(&self, key: &str, name: Option<&str>, view: RegView) {
        let (lookup, _) = Self::canonical_key(key, view);
        self.state
            .lock()
            .unwrap()
            .sticky_deletes
            .push((lookup, name.map(str::to_lowercase)));
    }

    pub fn recorded_writes(&self) -> Vec<RecordedWrite> {
        self.state.lock().unwrap().writes.clone()
    }

    pub fn recorded_deletes(&self) -> Vec<RecordedDelete> {
        self.state.lock().unwrap().deletes.clone()
    }

    pub fn recorded_exports(&self) -> Vec<String> {
        self.state.lock().unwrap().exports.clone()
    }

    fn check_error(rules: &[(String, String)], lookup: &str) -> Result<(), String> {
        for (pattern, err) in rules {
            if pattern.is_empty() || lookup.contains(pattern.as_str()) {
                return Err(err.clone());
            }
        }
        Ok(())
    }

    fn render_export_bytes(st: &InMemoryState, lookup: &str) -> Result<Vec<u8>, String> {
        let prefix = format!(r"{lookup}\");
        let matched: Vec<&StoredKey> = st
            .keys
            .iter()
            .filter(|(k, _)| k.as_str() == lookup || k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect();
        if matched.is_empty() {
            return Err(format!("Registry key '{lookup}' does not exist"));
        }
        let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
        for entry in matched {
            text.push_str(&format!("[{}]\r\n", entry.display_path));
            if let Some(ref def) = entry.default_value {
                text.push_str(&format_reg_data_line(None, def));
                text.push_str("\r\n");
            }
            for (display_name, data) in entry.values.values() {
                text.push_str(&format_reg_data_line(Some(display_name), data));
                text.push_str("\r\n");
            }
            text.push_str("\r\n");
        }
        Ok(utf16le_bom(&text))
    }
}

#[async_trait::async_trait]
impl RegistryStore for InMemoryRegistryStore {
    async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, String> {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        if st.mutated_since_verify_arm
            && let Some(ref err) = st.verify_read_error
        {
            return Err(err.clone());
        }
        Self::check_error(&st.read_errors, &lookup)?;

        let prefix = format!(r"{lookup}\");
        let mut results = Vec::new();
        for (k, entry) in &st.keys {
            if k.as_str() == lookup || (recursive && k.starts_with(&prefix)) {
                let mut values = Vec::new();
                if let Some(ref def) = entry.default_value {
                    values.push(def.to_reg_value(""));
                }
                for (display_name, data) in entry.values.values() {
                    values.push(data.to_reg_value(display_name));
                }
                results.push(RegKeyValues {
                    key: entry.display_path.clone(),
                    values,
                });
            }
        }
        if results.is_empty() {
            Ok(None)
        } else {
            Ok(Some(results))
        }
    }

    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String> {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        if st.mutated_since_verify_arm
            && let Some(ref err) = st.verify_read_error
        {
            return Err(err.clone());
        }
        Self::check_error(&st.read_errors, &lookup)?;

        let Some(entry) = st.keys.get(&lookup) else {
            return Ok(None);
        };
        Ok(match target {
            ValueTarget::Default => entry.default_value.as_ref().map(|d| d.to_reg_value("")),
            ValueTarget::Named(name) => entry
                .values
                .get(&name.to_lowercase())
                .map(|(display_name, d)| d.to_reg_value(display_name)),
        })
    }

    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String> {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        if st.mutated_since_verify_arm
            && let Some(ref err) = st.verify_read_error
        {
            return Err(err.clone());
        }
        Self::check_error(&st.read_errors, &lookup)?;

        let Some(entry) = st.keys.get(&lookup) else {
            return Ok(None);
        };
        Ok(Some(
            entry.default_value.as_ref().map(|d| d.to_reg_value("")),
        ))
    }

    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String> {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        if st.mutated_since_verify_arm
            && let Some(ref err) = st.verify_read_error
        {
            return Err(err.clone());
        }
        Self::check_error(&st.read_errors, &lookup)?;

        let Some(entry) = st.keys.get(&lookup) else {
            return Ok(Vec::new());
        };
        Ok(entry
            .values
            .values()
            .filter_map(|(display_name, data)| match data {
                RegData::Sz(_) | RegData::ExpandSz(_) => Some(data.to_reg_value(display_name)),
                _ => None,
            })
            .collect())
    }

    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        let (lookup, display) = Self::canonical_key(key, view);
        Self::check_error(&st.write_errors, &lookup)?;

        st.writes.push(RecordedWrite {
            key: key.to_string(),
            value: target.owned_label(),
            data: data.clone(),
            view,
        });
        st.mutated_since_verify_arm = true;

        let target_lower = target.owned_label().map(|s| s.to_lowercase());
        if st
            .sticky_writes
            .iter()
            .any(|(k, n)| k == &lookup && n == &target_lower)
        {
            return Ok(());
        }

        let entry = st.keys.entry(lookup).or_insert_with(|| StoredKey {
            display_path: display,
            default_value: None,
            values: BTreeMap::new(),
        });
        match target {
            ValueTarget::Default => entry.default_value = Some(data.clone()),
            ValueTarget::Named(name) => {
                entry
                    .values
                    .insert(name.to_lowercase(), (name.to_string(), data.clone()));
            }
        }
        Ok(())
    }

    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String> {
        let mut st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        Self::check_error(&st.delete_errors, &lookup)?;

        st.deletes.push(RecordedDelete {
            key: key.to_string(),
            value: target.owned_label(),
            view,
        });
        st.mutated_since_verify_arm = true;

        let target_lower = target.owned_label().map(|s| s.to_lowercase());
        if st
            .sticky_deletes
            .iter()
            .any(|(k, n)| k == &lookup && n == &target_lower)
        {
            return Ok(true);
        }

        let Some(entry) = st.keys.get_mut(&lookup) else {
            return Ok(false);
        };
        Ok(match target {
            ValueTarget::Default => entry.default_value.take().is_some(),
            ValueTarget::Named(name) => entry.values.remove(&name.to_lowercase()).is_some(),
        })
    }

    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String> {
        let mut st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        Self::check_error(&st.delete_errors, &lookup)?;

        st.deletes.push(RecordedDelete {
            key: key.to_string(),
            value: None,
            view,
        });
        st.mutated_since_verify_arm = true;

        if st
            .sticky_deletes
            .iter()
            .any(|(k, n)| k == &lookup && n.is_none())
        {
            return Ok(true);
        }

        let prefix = format!(r"{lookup}\");
        let to_remove: Vec<String> = st
            .keys
            .keys()
            .filter(|k| k.as_str() == lookup || k.starts_with(&prefix))
            .cloned()
            .collect();
        let removed = !to_remove.is_empty();
        for k in to_remove {
            st.keys.remove(&k);
        }
        Ok(removed)
    }

    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String> {
        let bytes = {
            let mut st = self.state.lock().unwrap();
            let (lookup, _) = Self::canonical_key(key, view);
            Self::check_error(&st.export_errors, &lookup)?;
            st.exports.push(key.to_string());
            Self::render_export_bytes(&st, &lookup)?
        };
        std::fs::write(dest_file, bytes).map_err(|e| format!("{}: {e}", dest_file.display()))
    }

    async fn find_clsid_inproc_servers(
        &self,
        _dll_name: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let st = self.state.lock().unwrap();
        Self::check_error(&st.read_errors, r"software\classes\clsid")?;
        let mut pairs = Vec::new();
        for entry in st.keys.values() {
            let lower = entry.display_path.to_lowercase();
            let under_clsid = lower.starts_with(r"hkey_local_machine\software\classes\clsid\")
                || lower.starts_with(r"hkey_current_user\software\classes\clsid\");
            if !under_clsid || !lower.ends_with(r"\inprocserver32") {
                continue;
            }
            let mut parts = entry.display_path.rsplit('\\');
            parts.next();
            let Some(clsid) = parts.next().filter(|c| c.starts_with('{')) else {
                continue;
            };
            if let Some(RegData::Sz(path) | RegData::ExpandSz(path)) = &entry.default_value {
                pairs.push((clsid.to_string(), path.clone()));
            }
        }
        Ok(pairs)
    }

    fn is_live_host(&self) -> bool {
        false
    }

    fn supports_direct_api(&self) -> bool {
        self.state.lock().unwrap().direct_api
    }
}

// ---------------------------------------------------------------------------
// Deep Transactional Module (`SafeRegistry`)
// ---------------------------------------------------------------------------

/// Deep transactional registry module consolidating WOW64 views, anchored
/// pre-mutation backups, mutations, and mandatory read-back verification.
///
/// Transactional invariants guaranteed by every mutating method:
/// 1. **Backup-before-mutate:** When `auto_backup` is enabled, ALL requested
///    backups run before ANY mutation executes. If ANY backup fails (including
///    a secondary key such as IPv6 `Tcpip6`), the operation aborts immediately
///    with [`RegistryError::BackupFailed`] and ZERO registry keys are modified.
/// 2. **Read-back verification:** Every write/delete reads back the mutated
///    target via the same [`RegView`] and fails honestly with
///    [`RegistryError::VerifyReadFailed`], [`RegistryError::VerifyMismatch`],
///    or [`RegistryError::StillPresent`] if the change did not stick.
#[derive(Clone)]
pub struct SafeRegistry {
    store: Arc<dyn RegistryStore>,
    backup_dir: PathBuf,
    auto_backup: bool,
}

impl SafeRegistry {
    pub fn new(store: Arc<dyn RegistryStore>) -> Self {
        Self {
            store,
            backup_dir: default_backup_dir(),
            auto_backup: true,
        }
    }

    /// Production live `SafeRegistry` backed by [`WindowsRegistryStore::live`].
    pub fn live(runner: Arc<dyn CommandRunner>) -> Self {
        Self::new(Arc::new(WindowsRegistryStore::live(runner)))
    }

    /// Runner-only `SafeRegistry` backed by [`WindowsRegistryStore::via_runner`].
    pub fn via_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self::new(Arc::new(WindowsRegistryStore::via_runner(runner)))
    }

    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    pub fn with_auto_backup(mut self, enabled: bool) -> Self {
        self.auto_backup = enabled;
        self
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    pub fn auto_backup(&self) -> bool {
        self.auto_backup
    }

    pub fn is_live_host(&self) -> bool {
        self.store.is_live_host()
    }

    pub fn supports_direct_api(&self) -> bool {
        self.store.supports_direct_api()
    }

    // -- Read operations ----------------------------------------------------

    pub async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, RegistryError> {
        self.store
            .query_key(key, view, recursive)
            .await
            .map_err(|reason| RegistryError::ReadFailed {
                target: key.to_string(),
                reason,
            })
    }

    pub async fn key_exists(&self, key: &str, view: RegView) -> Result<bool, RegistryError> {
        Ok(self
            .query_key(key, view, false)
            .await?
            .is_some_and(|keys| !keys.is_empty()))
    }

    pub async fn read_value(
        &self,
        key: &str,
        name: &str,
        view: RegView,
    ) -> Result<Option<RegValue>, RegistryError> {
        self.store
            .read_value(key, ValueTarget::Named(name), view)
            .await
            .map_err(|reason| RegistryError::ReadFailed {
                target: format!(r"{key}\{name}"),
                reason,
            })
    }

    pub async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, RegistryError> {
        self.store
            .read_default_value_state(key, view)
            .await
            .map_err(|reason| RegistryError::ReadFailed {
                target: format!(r"{key}\(Default)"),
                reason,
            })
    }

    pub async fn read_dword(
        &self,
        key: &str,
        name: &str,
        view: RegView,
    ) -> Result<Option<u32>, RegistryError> {
        let Some(val) = self.read_value(key, name, view).await? else {
            return Ok(None);
        };
        if !val.kind.eq_ignore_ascii_case("REG_DWORD") {
            return Ok(None);
        }
        Ok(val.number().and_then(|n| u32::try_from(n).ok()))
    }

    pub async fn read_string_values(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Vec<RegValue>, RegistryError> {
        self.store
            .read_string_values(key, view)
            .await
            .map_err(|reason| RegistryError::ReadFailed {
                target: key.to_string(),
                reason,
            })
    }

    pub async fn find_clsid_inproc_servers(
        &self,
        dll_name: &str,
    ) -> Result<Vec<(String, String)>, RegistryError> {
        self.store
            .find_clsid_inproc_servers(dll_name)
            .await
            .map_err(|reason| RegistryError::ReadFailed {
                target: format!("CLSID({dll_name})"),
                reason,
            })
    }

    // -- Pre-mutation backup barrier ----------------------------------------

    async fn backup_one(&self, spec: &BackupSpec) -> Result<Option<BackupRecord>, RegistryError> {
        let mgr = RegBackupManager::with_dir(self.backup_dir.clone());
        let target = spec.key_label();
        let map_err = |reason: String| RegistryError::BackupFailed {
            target: target.clone(),
            reason,
        };
        match spec {
            BackupSpec::Key {
                key,
                view,
                description,
            } => mgr
                .export_key_with_store(&*self.store, key, *view, description)
                .await
                .map(Some)
                .map_err(map_err),
            BackupSpec::KeyIfExists {
                key,
                view,
                description,
            } => {
                let exists = self
                    .store
                    .query_key(key, *view, false)
                    .await
                    .map_err(&map_err)?
                    .is_some();
                if !exists {
                    return Ok(None);
                }
                mgr.export_key_with_store(&*self.store, key, *view, description)
                    .await
                    .map(Some)
                    .map_err(map_err)
            }
            BackupSpec::Value {
                key,
                name,
                view,
                description,
            } => mgr
                .export_value_with_store(&*self.store, key, name, *view, description)
                .await
                .map(Some)
                .map_err(map_err),
            BackupSpec::ValueOrKey {
                key,
                name,
                view,
                description,
            } => {
                let val_exists = self
                    .store
                    .read_value(key, ValueTarget::Named(name), *view)
                    .await
                    .map_err(&map_err)?
                    .is_some();
                if val_exists {
                    mgr.export_value_with_store(&*self.store, key, name, *view, description)
                        .await
                        .map(Some)
                        .map_err(map_err)
                } else {
                    mgr.export_key_with_store(&*self.store, key, *view, description)
                        .await
                        .map(Some)
                        .map_err(map_err)
                }
            }
        }
    }

    /// Execute all pre-mutation backups when `auto_backup` is enabled,
    /// aborting on the first failure.
    async fn backup_all(&self, specs: &[BackupSpec]) -> Result<Vec<BackupRecord>, RegistryError> {
        if !self.auto_backup {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        for spec in specs {
            if let Some(rec) = self.backup_one(spec).await? {
                records.push(rec);
            }
        }
        Ok(records)
    }

    // -- Transactional write/delete operations ------------------------------

    async fn verify_written(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        expected: &RegData,
        view: RegView,
    ) -> Result<(), RegistryError> {
        let actual = self
            .store
            .read_value(key, target.clone(), view)
            .await
            .map_err(|reason| RegistryError::VerifyReadFailed {
                key: key.to_string(),
                value: target.owned_label(),
                reason,
            })?;
        match actual {
            Some(ref val) if expected.matches_reg_value(val) => Ok(()),
            other => Err(RegistryError::VerifyMismatch {
                key: key.to_string(),
                value: target.owned_label(),
                expected: expected.describe(),
                actual: other.map_or_else(
                    || "missing".to_string(),
                    |v| format!("{} '{}'", v.kind, v.data),
                ),
            }),
        }
    }

    /// Back up (when enabled), write `key\name = data`, and verify exact type
    /// and data on read-back.
    pub async fn set_value_verified(
        &self,
        key: &str,
        name: &str,
        data: &RegData,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let records = match backup {
            Some(spec) => self.backup_all(&[spec]).await?,
            None => Vec::new(),
        };
        self.store
            .set_value(key, ValueTarget::Named(name), data, view)
            .await
            .map_err(|reason| RegistryError::WriteFailed {
                key: key.to_string(),
                value: Some(name.to_string()),
                reason,
            })?;
        self.verify_written(key, ValueTarget::Named(name), data, view)
            .await?;
        Ok(records.into_iter().next())
    }

    /// Back up (when enabled), write `key\(Default) = data`, and verify exact
    /// type and data on read-back.
    pub async fn set_default_value_verified(
        &self,
        key: &str,
        data: &RegData,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let records = match backup {
            Some(spec) => self.backup_all(&[spec]).await?,
            None => Vec::new(),
        };
        self.store
            .set_value(key, ValueTarget::Default, data, view)
            .await
            .map_err(|reason| RegistryError::WriteFailed {
                key: key.to_string(),
                value: None,
                reason,
            })?;
        self.verify_written(key, ValueTarget::Default, data, view)
            .await?;
        Ok(records.into_iter().next())
    }

    /// Back up ALL targets first (aborting before any write on failure), write
    /// all `ops`, and read back every written value to verify.
    pub async fn set_values_verified(
        &self,
        ops: &[SetValueOp],
        backups: &[BackupSpec],
    ) -> Result<Vec<BackupRecord>, RegistryError> {
        let records = self.backup_all(backups).await?;
        for op in ops {
            self.store
                .set_value(&op.key, op.target.as_target(), &op.data, op.view)
                .await
                .map_err(|reason| RegistryError::WriteFailed {
                    key: op.key.clone(),
                    value: op.target.as_target().owned_label(),
                    reason,
                })?;
        }
        for op in ops {
            self.verify_written(&op.key, op.target.as_target(), &op.data, op.view)
                .await?;
        }
        Ok(records)
    }

    /// Back up (when enabled), delete `key\name`, and read back to confirm the
    /// value is gone.
    pub async fn delete_value_verified(
        &self,
        key: &str,
        name: &str,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let records = match backup {
            Some(spec) => self.backup_all(&[spec]).await?,
            None => Vec::new(),
        };
        self.store
            .delete_value(key, ValueTarget::Named(name), view)
            .await
            .map_err(|reason| RegistryError::DeleteFailed {
                key: key.to_string(),
                value: Some(name.to_string()),
                reason,
            })?;
        let after = self
            .store
            .read_value(key, ValueTarget::Named(name), view)
            .await
            .map_err(|reason| RegistryError::VerifyReadFailed {
                key: key.to_string(),
                value: Some(name.to_string()),
                reason,
            })?;
        if after.is_some() {
            return Err(RegistryError::StillPresent {
                key: key.to_string(),
                value: Some(name.to_string()),
            });
        }
        Ok(records.into_iter().next())
    }

    /// Back up ALL targets first (aborting before any delete on failure),
    /// delete all `ops`, and read back every value to confirm removal.
    pub async fn delete_values_verified(
        &self,
        ops: &[DeleteValueOp],
        backups: &[BackupSpec],
    ) -> Result<Vec<BackupRecord>, RegistryError> {
        let records = self.backup_all(backups).await?;
        for op in ops {
            self.store
                .delete_value(&op.key, ValueTarget::Named(&op.name), op.view)
                .await
                .map_err(|reason| RegistryError::DeleteFailed {
                    key: op.key.clone(),
                    value: Some(op.name.clone()),
                    reason,
                })?;
        }
        for op in ops {
            let after = self
                .store
                .read_value(&op.key, ValueTarget::Named(&op.name), op.view)
                .await
                .map_err(|reason| RegistryError::VerifyReadFailed {
                    key: op.key.clone(),
                    value: Some(op.name.clone()),
                    reason,
                })?;
            if after.is_some() {
                return Err(RegistryError::StillPresent {
                    key: op.key.clone(),
                    value: Some(op.name.clone()),
                });
            }
        }
        Ok(records)
    }

    /// Back up (when enabled), recursively delete `key`, and read back to
    /// confirm the key is gone.
    pub async fn delete_key_verified(
        &self,
        key: &str,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let records = match backup {
            Some(spec) => self.backup_all(&[spec]).await?,
            None => Vec::new(),
        };
        self.store
            .delete_key(key, view)
            .await
            .map_err(|reason| RegistryError::DeleteFailed {
                key: key.to_string(),
                value: None,
                reason,
            })?;
        let after = self
            .store
            .query_key(key, view, false)
            .await
            .map_err(|reason| RegistryError::VerifyReadFailed {
                key: key.to_string(),
                value: None,
                reason,
            })?;
        let expected_key = resolve_view_path(key, view);
        let expected_prefix = format!("{expected_key}\\").to_ascii_lowercase();
        let still_present = after.is_some_and(|keys| {
            keys.iter().any(|entry| {
                let resolved = resolve_view_path(&entry.key, view);
                resolved.eq_ignore_ascii_case(&expected_key)
                    || resolved.to_ascii_lowercase().starts_with(&expected_prefix)
            })
        });
        if still_present {
            return Err(RegistryError::StillPresent {
                key: key.to_string(),
                value: None,
            });
        }
        Ok(records.into_iter().next())
    }

    /// Run an external command/mutation closure ONLY AFTER every backup in
    /// `backups` succeeds (when `auto_backup` is enabled).
    ///
    /// Eliminates partial-backup ordering bugs (such as `f9de66f` where a
    /// secondary IPv6 key backup failed after IPv4 succeeded).
    pub async fn run_with_backups<T, F, Fut>(
        &self,
        backups: &[BackupSpec],
        mutate: F,
    ) -> Result<(Vec<BackupRecord>, T), RegistryError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, String>>,
    {
        let records = self.backup_all(backups).await?;
        let value = mutate()
            .await
            .map_err(|reason| RegistryError::MutationFailed { reason })?;
        Ok((records, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use crate::utils::test_tmp::TempDir;

    #[test]
    fn a_key_is_deleted_with_every_key_below_it_and_nothing_beside_it() {
        let dir = TempDir::new("registry_delete_tree");
        let root = winreg::RegKey::load_app_key(dir.join("run.dat"), false).unwrap();
        let (key, _) = root.create_subkey("UserChoice").unwrap();
        key.set_value("ProgId", &"broken").unwrap();
        key.create_subkey(r"Below\Deeper").unwrap();
        key.create_subkey("Second").unwrap();
        root.create_subkey("Beside").unwrap();
        drop(key);

        delete_key_tree(&root, "UserChoice", 0).unwrap();
        assert!(root.open_subkey("UserChoice").is_err());
        assert!(root.open_subkey("Beside").is_ok());
        assert_eq!(
            delete_key_tree(&root, "UserChoice", 0).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// An application hive refuses permissions of its own, so a value that
    /// cannot be read stands in for a subkey that denies reading.
    #[test]
    fn a_tree_that_cannot_be_read_whole_is_an_error_not_a_smaller_tree() {
        use winreg::enums::RegType::REG_DWORD;

        let dir = TempDir::new("registry_unreadable");
        let root = winreg::RegKey::load_app_key(dir.join("run.dat"), false).unwrap();
        let (below, _) = root.create_subkey(r"Tree\Below").unwrap();
        let tree = root.open_subkey("Tree").unwrap();
        let read = |recursive| {
            let mut out = Vec::new();
            collect_key_win32(&tree, "Tree".into(), 0, recursive, &mut out).map(|()| out.len())
        };
        assert_eq!(read(true), Ok(2));

        let three_bytes = winreg::RegValue {
            bytes: vec![1, 0, 0].into(),
            vtype: REG_DWORD,
        };
        below.set_raw_value("Broken", &three_bytes).unwrap();
        assert!(read(true).is_err());
        assert_eq!(read(false), Ok(1));
    }

    // Captured on a German Windows 11; see tests/fixtures/README.md.
    const WU_POLICY: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_wu_policy.bin");
    const WINHTTP: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_winhttp_direct.bin");
    const MISSING_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_missing_key_de.bin");
    const SPLIT_THRESHOLD: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_svchost_split_threshold.bin");
    const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";

    #[test]
    fn reads_keys_values_and_types() {
        let keys = parse_reg_query(&decode_output(WU_POLICY));
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].key,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
        );
        let value = keys[0].value("ExcludeWUDriversInQualityUpdate").unwrap();
        assert_eq!(value.kind, "REG_DWORD");
        assert_eq!(value.number(), Some(1));
    }

    #[test]
    fn reads_binary_data() {
        let keys = parse_reg_query(&decode_output(WINHTTP));
        let value = keys[0].value("WinHttpSettings").unwrap();
        assert_eq!(value.kind, "REG_BINARY");
        assert_eq!(value.data, "1800000000000000010000000000000000000000");
    }

    #[test]
    fn names_with_spaces_and_empty_data() {
        let keys = parse_reg_query(
            "\r\nHKEY_CURRENT_USER\\Software\\X\r\n    My Value    REG_SZ    a  b\r\n    Empty    REG_SZ    \r\n",
        );
        assert_eq!(keys[0].value("My Value").unwrap().data, "a  b");
        assert_eq!(keys[0].value("Empty").unwrap().data, "");
    }

    #[test]
    fn find_accepts_the_short_hive_name() {
        let keys = parse_reg_query(&decode_output(WU_POLICY));
        assert!(
            find(
                &keys,
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
                "ExcludeWUDriversInQualityUpdate"
            )
            .is_some()
        );
        assert!(
            find(
                &keys,
                r"HKLM\SOFTWARE\Other",
                "ExcludeWUDriversInQualityUpdate"
            )
            .is_none()
        );
        assert!(drivers_excluded_from_updates(&keys));
        assert!(!drivers_excluded_from_updates(&[]));
    }

    #[tokio::test]
    async fn one_value_is_read_by_its_name() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v SvcHostSplitThresholdInKB",
            CmdOutput::ok(decode_output(SPLIT_THRESHOLD)),
        );
        let value = query_value(&mock, CONTROL_KEY, "SvcHostSplitThresholdInKB")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(value.kind, "REG_DWORD");
        assert_eq!(value.number(), Some(3_670_016));
        assert_eq!(
            mock.executed(),
            [format!(
                "reg.exe query {CONTROL_KEY} /v SvcHostSplitThresholdInKB"
            )]
        );
    }

    #[tokio::test]
    async fn a_missing_value_is_none_and_a_runner_failure_an_error() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Missing",
            CmdOutput::with_output(1, "\r\n\r\n", decode_output(MISSING_DE)),
        );
        assert_eq!(query_value(&mock, CONTROL_KEY, "Missing").await, Ok(None));
        assert!(query_value(&mock, CONTROL_KEY, "Other").await.is_err());
    }

    #[test]
    fn string_values_are_read_as_they_are_stored() {
        use winreg::enums::RegType::REG_EXPAND_SZ;

        let dir = TempDir::new("registry_utf16");
        let root = winreg::RegKey::load_app_key(dir.join("run.dat"), false).unwrap();
        let (key, _) = root.create_subkey("Run").unwrap();

        let program = "\"C:\\Users\\\u{141}ukasz\\\u{20ac} \u{65e5}\u{672c}\\tool.exe\" --tray";
        key.set_value("Tool", &program).unwrap();
        key.set_value("", &"the unnamed default value").unwrap();
        key.set_value("Count", &1u32).unwrap();
        let expand: Vec<u8> = "%windir%\\x.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        key.set_raw_value(
            "Expand",
            &winreg::RegValue {
                bytes: expand.into(),
                vtype: REG_EXPAND_SZ,
            },
        )
        .unwrap();

        let mut values = string_values_of(&key);
        values.sort_by(|a, b| a.name.cmp(&b.name));
        let value = |name: &str, kind: &str, data: &str| RegValue {
            name: name.to_string(),
            kind: kind.to_string(),
            data: data.to_string(),
        };
        assert_eq!(
            values,
            [
                value("Expand", "REG_EXPAND_SZ", "%windir%\\x.exe"),
                value("Tool", "REG_SZ", program),
            ]
        );
    }

    #[test]
    fn a_key_is_read_from_the_registry_and_a_missing_one_is_empty() {
        let run = read_string_values_win32(
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            RegView::Default,
        );
        assert!(run.is_ok(), "{run:?}");
        assert_eq!(
            read_string_values_win32(r"HKCU\Software\WinMedic-no-such-key", RegView::Default),
            Ok(Vec::new())
        );
        assert!(read_string_values_win32(r"HK_INVALID\NoSuchHive", RegView::Default).is_err());
    }

    #[tokio::test]
    async fn a_missing_key_is_none_not_an_error() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "reg.exe",
            CmdOutput {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: decode_output(MISSING_DE),
            },
        );
        assert_eq!(query(&mock, r"HKLM\SOFTWARE\Nope", false).await, Ok(None));
    }

    #[tokio::test]
    async fn access_denied_and_policy_errors_on_exit_1_return_err() {
        let cases = [
            ("en_denied", "ERROR: Access is denied.", false),
            ("de_denied", "FEHLER: Zugriff verweigert", false),
            ("en_syntax", "ERROR: Invalid syntax.", false),
            ("en_keyname", "ERROR: Invalid key name.", false),
            (
                "en_policy_stderr",
                "ERROR: Registry editing has been disabled by your administrator.",
                false,
            ),
            (
                "de_policy_stderr",
                "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
                false,
            ),
            (
                "fr_policy_stderr",
                "ERREUR : La modification du Registre a été désactivée par votre administrateur.",
                false,
            ),
            (
                "ru_policy_stderr",
                "ОШИБКА: Редактирование реестра запрещено администратором.",
                false,
            ),
            (
                "ja_policy_stderr",
                "エラー: レジストリ編集は、管理者によって使用不可にされています。",
                false,
            ),
            (
                "zh_policy_stderr",
                "错误: 注册表编辑已被管理员禁用。",
                false,
            ),
            (
                "ko_policy_stderr",
                "오류: 관리자가 레지스트리 편집을 사용하지 않도록 설정했습니다.",
                false,
            ),
            (
                "en_policy_stdout",
                "ERROR: Registry editing has been disabled by your administrator.",
                true,
            ),
        ];

        for (case, err_text, on_stdout) in cases {
            let mock = MockCommandRunner::new();
            let output = if on_stdout {
                CmdOutput::with_output(1, err_text, "")
            } else {
                CmdOutput::with_output(1, "", err_text)
            };
            mock.add_response("reg.exe", output);
            assert!(
                query(&mock, r"HKLM\SECURITY\SAM", false).await.is_err(),
                "{case}: query must return Err"
            );
            assert!(
                query_value(&mock, r"HKLM\SECURITY\SAM", "Secret")
                    .await
                    .is_err(),
                "{case}: query_value must return Err"
            );
        }
    }

    #[test]
    fn dword_read_delete_and_reg_export_work_on_private_app_hive() {
        let dir = TempDir::new("registry_dword");
        let root = winreg::RegKey::load_app_key(dir.join("policy.dat"), false).unwrap();
        let (key, _) = root.create_subkey("System").unwrap();

        assert_eq!(
            read_value_from_regkey(&key, "DisableRegistryTools").unwrap(),
            None
        );
        key.set_value("DisableRegistryTools", &2u32).unwrap();
        key.set_value("NotADword", &"hello").unwrap();

        assert_eq!(
            read_value_from_regkey(&key, "DisableRegistryTools")
                .unwrap()
                .and_then(|v| v.number()),
            Some(2)
        );
        assert_eq!(
            read_value_from_regkey(&key, "NotADword")
                .unwrap()
                .and_then(|v| v.number()),
            None
        );

        assert!(delete_value_from_key(&key, "DisableRegistryTools").unwrap());
        assert_eq!(
            read_value_from_regkey(&key, "DisableRegistryTools").unwrap(),
            None
        );
        assert!(!delete_value_from_key(&key, "DisableRegistryTools").unwrap());

        let exported = format_dword_reg_export(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            2,
        );
        assert_eq!(&exported[..2], b"\xFF\xFE");
        let u16s: Vec<u16> = exported[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let text = String::from_utf16(&u16s).unwrap();
        assert!(text.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(text.contains(
            r"[HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]"
        ));
        assert!(text.contains(r#""DisableRegistryTools"=dword:00000002"#));
    }

    // -----------------------------------------------------------------------
    // Zone A/B Transactional SafeRegistry + InMemoryRegistryStore Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn safe_registry_wow64_32_and_64_views_are_isolated_and_aligned_with_wow6432node() {
        let store = InMemoryRegistryStore::new();
        let dir = TempDir::new("safe_reg_wow64");
        let safe = SafeRegistry::new(Arc::new(store.clone()))
            .with_backup_dir(dir.join("backups"))
            .with_auto_backup(false);

        const KEY_64: &str = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
        const KEY_32_EXPLICIT: &str = r"HKLM\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers";

        // Write into 64-bit view and 32-bit view under the same logical key path.
        safe.set_value_verified(
            KEY_64,
            "icd64.json",
            &RegData::Dword(0),
            RegView::Wow64_64,
            None,
        )
        .await
        .unwrap();
        safe.set_value_verified(
            KEY_64,
            "icd32.json",
            &RegData::Dword(0),
            RegView::Wow64_32,
            None,
        )
        .await
        .unwrap();

        let cases = [
            (
                "64-bit sees icd64",
                KEY_64,
                "icd64.json",
                RegView::Wow64_64,
                Some(0),
            ),
            (
                "64-bit does not see icd32",
                KEY_64,
                "icd32.json",
                RegView::Wow64_64,
                None,
            ),
            (
                "32-bit sees icd32",
                KEY_64,
                "icd32.json",
                RegView::Wow64_32,
                Some(0),
            ),
            (
                "32-bit does not see icd64",
                KEY_64,
                "icd64.json",
                RegView::Wow64_32,
                None,
            ),
            (
                "explicit WOW6432Node in 64-bit view aliases 32-bit view",
                KEY_32_EXPLICIT,
                "icd32.json",
                RegView::Wow64_64,
                Some(0),
            ),
        ];
        for (case, key, val, view, expected) in cases {
            assert_eq!(
                safe.read_dword(key, val, view).await.unwrap(),
                expected,
                "{case}"
            );
        }

        // Deleting via explicit WOW6432Node removes it from the 32-bit view while leaving 64-bit untouched.
        safe.delete_value_verified(KEY_32_EXPLICIT, "icd32.json", RegView::Wow64_64, None)
            .await
            .unwrap();
        assert_eq!(
            safe.read_dword(KEY_64, "icd32.json", RegView::Wow64_32)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            safe.read_dword(KEY_64, "icd64.json", RegView::Wow64_64)
                .await
                .unwrap(),
            Some(0)
        );
    }

    #[tokio::test]
    async fn safe_registry_backup_failure_aborts_before_any_mutation_table() {
        const KEY_A: &str =
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{1}";
        const KEY_B: &str =
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{1}";

        enum CaseOp {
            SetValue,
            DeleteValue,
            DeleteKey,
            /// Regression class `f9de66f`: first key backup succeeds, second (IPv6) fails -> ZERO mutation.
            MultiBackupRunWithBackups,
        }

        for (label, op) in [
            ("set_value", CaseOp::SetValue),
            ("delete_value", CaseOp::DeleteValue),
            ("delete_key", CaseOp::DeleteKey),
            (
                "f9de66f_ipv6_backup_fail",
                CaseOp::MultiBackupRunWithBackups,
            ),
        ] {
            let dir = TempDir::new(&format!("safe_reg_abort_{label}"));
            let store = InMemoryRegistryStore::new();
            store.insert_sz(KEY_A, "NameServer", "1.1.1.1");
            store.insert_sz(KEY_B, "NameServer", "2606:4700:4700::1111");
            match op {
                CaseOp::MultiBackupRunWithBackups => {
                    store.fail_exports_matching("tcpip6", "simulated ipv6 export failure");
                }
                _ => {
                    store.fail_exports_matching("tcpip", "simulated export failure");
                }
            }

            let safe = SafeRegistry::new(Arc::new(store.clone()))
                .with_backup_dir(dir.join("backups"))
                .with_auto_backup(true);

            let mut external_ran = false;
            let err = match op {
                CaseOp::SetValue => safe
                    .set_value_verified(
                        KEY_A,
                        "NameServer",
                        &RegData::Sz(String::new()),
                        RegView::Default,
                        Some(BackupSpec::key(KEY_A, RegView::Default, "before set")),
                    )
                    .await
                    .unwrap_err(),
                CaseOp::DeleteValue => safe
                    .delete_value_verified(
                        KEY_A,
                        "NameServer",
                        RegView::Default,
                        Some(BackupSpec::key(
                            KEY_A,
                            RegView::Default,
                            "before delete val",
                        )),
                    )
                    .await
                    .unwrap_err(),
                CaseOp::DeleteKey => safe
                    .delete_key_verified(
                        KEY_A,
                        RegView::Default,
                        Some(BackupSpec::key(
                            KEY_A,
                            RegView::Default,
                            "before delete key",
                        )),
                    )
                    .await
                    .unwrap_err(),
                CaseOp::MultiBackupRunWithBackups => safe
                    .run_with_backups(
                        &[
                            BackupSpec::key(KEY_A, RegView::Default, "ipv4"),
                            BackupSpec::key(KEY_B, RegView::Default, "ipv6"),
                        ],
                        || {
                            external_ran = true;
                            async { Ok(()) }
                        },
                    )
                    .await
                    .unwrap_err(),
            };

            assert!(
                matches!(err, RegistryError::BackupFailed { .. }),
                "{label}: expected BackupFailed, got {err:?}"
            );
            assert!(!external_ran, "{label}: mutation closure must not run");
            assert!(
                store.recorded_writes().is_empty(),
                "{label}: zero writes must happen after backup failure"
            );
            assert!(
                store.recorded_deletes().is_empty(),
                "{label}: zero deletes must happen after backup failure"
            );
            assert_eq!(
                store.get_value_sync(KEY_A, "NameServer", RegView::Default),
                Some(RegData::Sz("1.1.1.1".to_string())),
                "{label}: stored value must remain untouched"
            );
        }
    }

    #[tokio::test]
    async fn safe_registry_readback_verification_detects_sticky_and_io_failures() {
        const KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        const VAL: &str = "EnableLUA";

        // 1. Sticky write -> VerifyMismatch
        {
            let dir = TempDir::new("safe_reg_sticky_write");
            let store = InMemoryRegistryStore::new();
            store.insert_dword_view(KEY, VAL, 0, RegView::Wow64_64);
            store.make_write_sticky(KEY, Some(VAL), RegView::Wow64_64);
            let safe = SafeRegistry::new(Arc::new(store.clone()))
                .with_backup_dir(dir.join("backups"))
                .with_auto_backup(true);
            let err = safe
                .set_value_verified(
                    KEY,
                    VAL,
                    &RegData::Dword(1),
                    RegView::Wow64_64,
                    Some(BackupSpec::value(KEY, VAL, RegView::Wow64_64, "uac")),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, RegistryError::VerifyMismatch { .. }),
                "expected VerifyMismatch, got {err:?}"
            );
            // Backup was still anchored before the write attempt.
            assert_eq!(
                RegBackupManager::with_dir(dir.join("backups"))
                    .list_backups()
                    .len(),
                1
            );
        }

        // 2. Read-back I/O error after write -> VerifyReadFailed
        {
            let dir = TempDir::new("safe_reg_verify_io");
            let store = InMemoryRegistryStore::new();
            store.insert_dword_view(KEY, VAL, 0, RegView::Wow64_64);
            store.fail_verify_read_after_mutation("read-back denied");
            let safe = SafeRegistry::new(Arc::new(store))
                .with_backup_dir(dir.join("backups"))
                .with_auto_backup(false);
            let err = safe
                .set_value_verified(KEY, VAL, &RegData::Dword(1), RegView::Wow64_64, None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, RegistryError::VerifyReadFailed { .. }),
                "expected VerifyReadFailed, got {err:?}"
            );
        }

        // 3. Sticky delete value -> StillPresent
        {
            let dir = TempDir::new("safe_reg_sticky_del_val");
            let store = InMemoryRegistryStore::new();
            store.insert_dword(KEY, "DisableRegistryTools", 2);
            store.make_delete_sticky(KEY, Some("DisableRegistryTools"), RegView::Default);
            let safe = SafeRegistry::new(Arc::new(store))
                .with_backup_dir(dir.join("backups"))
                .with_auto_backup(false);
            let err = safe
                .delete_value_verified(KEY, "DisableRegistryTools", RegView::Default, None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, RegistryError::StillPresent { value: Some(_), .. }),
                "expected StillPresent for value, got {err:?}"
            );
        }

        // 4. Sticky delete key -> StillPresent
        {
            let dir = TempDir::new("safe_reg_sticky_del_key");
            let store = InMemoryRegistryStore::new();
            store.insert_sz(r"HKLM\SOFTWARE\WinMedicTest\Lock", "Product", "App");
            store.make_delete_sticky(r"HKLM\SOFTWARE\WinMedicTest\Lock", None, RegView::Default);
            let safe = SafeRegistry::new(Arc::new(store))
                .with_backup_dir(dir.join("backups"))
                .with_auto_backup(false);
            let err = safe
                .delete_key_verified(r"HKLM\SOFTWARE\WinMedicTest\Lock", RegView::Default, None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, RegistryError::StillPresent { value: None, .. }),
                "expected StillPresent for key, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn safe_registry_anchors_backups_for_all_types_and_supports_9225b8d_rollback() {
        let dir = TempDir::new("safe_reg_9225b8d");
        let backup_dir = dir.join("backups");
        let store = InMemoryRegistryStore::new();
        const HAD: &str = "{11111111-0000-0000-0000-000000000000}";
        const ADDED: &str = "{22222222-0000-0000-0000-000000000000}";
        const FOREIGN: &str = "{33333333-0000-0000-0000-000000000000}";

        store.insert_sz(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            HAD,
            format!("{SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL"),
        );
        store.insert_sz(SHELL_EXTENSIONS_BLOCKED_KEY, FOREIGN, "");

        let safe = SafeRegistry::new(Arc::new(store.clone()))
            .with_backup_dir(backup_dir.clone())
            .with_auto_backup(true);

        // Transactionally back up Blocked key and add a new WinMedic block.
        let records = safe
            .set_values_verified(
                &[SetValueOp::named(
                    SHELL_EXTENSIONS_BLOCKED_KEY,
                    ADDED,
                    RegData::Sz(format!("{SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL")),
                    RegView::Default,
                )],
                &[BackupSpec::key_if_exists(
                    SHELL_EXTENSIONS_BLOCKED_KEY,
                    RegView::Default,
                    "Before blocking NEW.DLL",
                )],
            )
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            store.get_value_sync(SHELL_EXTENSIONS_BLOCKED_KEY, ADDED, RegView::Default),
            Some(RegData::Sz(format!(
                "{SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL"
            )))
        );

        // Verify the anchored backup produced by InMemoryRegistryStore passes
        // RegBackupManager's full rollback validation and triggers 9225b8d
        // removal of ONLY WinMedic's newly added block.
        let long_key = expand_hive(SHELL_EXTENSIONS_BLOCKED_KEY);
        let query_out = format!(
            "\r\n{long_key}\r\n    {HAD}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL\r\n    {ADDED}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL\r\n    {FOREIGN}    REG_SZ    \r\n\r\n"
        );
        let rollback_runner = MockCommandRunner::new();
        rollback_runner.add_response("reg.exe import", CmdOutput::ok(""));
        rollback_runner.add_response("reg.exe query", CmdOutput::ok(query_out));
        rollback_runner.add_response("reg.exe delete", CmdOutput::ok(""));

        let mgr = RegBackupManager::with_dir(backup_dir);
        mgr.restore_key_with(&rollback_runner, &records[0].file_path)
            .await
            .unwrap();
        let deletes: Vec<String> = rollback_runner
            .executed()
            .into_iter()
            .filter(|c| c.starts_with("reg.exe delete"))
            .collect();
        assert_eq!(
            deletes,
            vec![format!(
                "reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {ADDED} /f"
            )]
        );
    }

    #[tokio::test]
    async fn safe_registry_supports_default_value_create_write_and_delete() {
        let dir = TempDir::new("safe_reg_default");
        let store = InMemoryRegistryStore::new();
        const KEY: &str = r"HKLM\SOFTWARE\Classes\exefile\shell\open\command";
        let safe = SafeRegistry::new(Arc::new(store.clone()))
            .with_backup_dir(dir.join("backups"))
            .with_auto_backup(true);

        // Missing key -> Ok(None)
        assert_eq!(
            safe.read_default_value_state(KEY, RegView::Default)
                .await
                .unwrap(),
            None
        );

        // Key exists without default -> Ok(Some(None))
        store.create_key(KEY, RegView::Default);
        assert_eq!(
            safe.read_default_value_state(KEY, RegView::Default)
                .await
                .unwrap(),
            Some(None)
        );

        // Write default value with KeyIfExists backup -> anchored + verified.
        let rec = safe
            .set_default_value_verified(
                KEY,
                &RegData::Sz(r#""%1" %*"#.to_string()),
                RegView::Default,
                Some(BackupSpec::key_if_exists(
                    KEY,
                    RegView::Default,
                    "Before restoring exefile open command",
                )),
            )
            .await
            .unwrap();
        assert!(rec.is_some());
        let after = safe
            .read_default_value_state(KEY, RegView::Default)
            .await
            .unwrap()
            .flatten()
            .unwrap();
        assert_eq!(after.data, r#""%1" %*"#);
    }

    #[tokio::test]
    async fn safe_registry_wow64_32_delete_key_verified_catches_undeleted_keys_across_both_adapters()
     {
        const KEY: &str = r"HKLM\SOFTWARE\WinMedicWow64DeleteTest";

        // 1. InMemoryRegistryStore: sticky delete returns StillPresent; normal delete succeeds.
        let mem = InMemoryRegistryStore::new();
        mem.insert_dword_view(KEY, "Flag", 1, RegView::Wow64_32);
        mem.make_delete_sticky(KEY, None, RegView::Wow64_32);
        let safe_mem = SafeRegistry::new(Arc::new(mem.clone())).with_auto_backup(false);
        let err = safe_mem
            .delete_key_verified(KEY, RegView::Wow64_32, None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RegistryError::StillPresent { value: None, .. }
        ));

        let mem_ok = InMemoryRegistryStore::new();
        mem_ok.insert_dword_view(KEY, "Flag", 1, RegView::Wow64_32);
        let safe_mem_ok = SafeRegistry::new(Arc::new(mem_ok.clone())).with_auto_backup(false);
        safe_mem_ok
            .delete_key_verified(KEY, RegView::Wow64_32, None)
            .await
            .unwrap();
        assert!(!mem_ok.key_exists_sync(KEY, RegView::Wow64_32));

        // 2. WindowsRegistryStore::via_runner: `reg query <key> /reg:32` returns an
        //    unredirected header (`HKEY_LOCAL_MACHINE\SOFTWARE\...` without WOW6432Node).
        //    delete_key_verified MUST still detect StillPresent when the key remains!
        let unredirected_output = format!(
            "\r\n{}\r\n    Flag    REG_DWORD    0x1\r\n\r\n",
            expand_hive(KEY)
        );
        let mock_stuck = MockCommandRunner::new();
        mock_stuck.add_response("reg.exe delete", CmdOutput::ok(""));
        mock_stuck.add_response(
            format!("reg.exe query {KEY} /reg:32"),
            CmdOutput::ok(unredirected_output),
        );
        let safe_runner_stuck =
            SafeRegistry::via_runner(Arc::new(mock_stuck)).with_auto_backup(false);
        let err = safe_runner_stuck
            .delete_key_verified(KEY, RegView::Wow64_32, None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RegistryError::StillPresent { value: None, .. }
        ));

        let mock_gone = MockCommandRunner::new();
        mock_gone.add_response("reg.exe delete", CmdOutput::ok(""));
        mock_gone.add_response(
            format!("reg.exe query {KEY} /reg:32"),
            CmdOutput::with_output(1, "", decode_output(MISSING_DE)),
        );
        let safe_runner_gone =
            SafeRegistry::via_runner(Arc::new(mock_gone)).with_auto_backup(false);
        safe_runner_gone
            .delete_key_verified(KEY, RegView::Wow64_32, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn safe_registry_wow64_32_backups_round_trip_through_restore_validation() {
        use crate::safety::reg_backup::test_support::text_of;

        const KEY: &str = r"HKLM\SOFTWARE\WinMedicWow64BackupTest";
        const WOW64_CANONICAL: &str =
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\WinMedicWow64BackupTest";

        #[derive(Clone, Copy)]
        enum BackupCase {
            Key,
            DwordValue,
            StringValue,
        }

        for (label, case) in [
            ("key", BackupCase::Key),
            ("dword_value", BackupCase::DwordValue),
            ("sz_value", BackupCase::StringValue),
        ] {
            let dir = TempDir::new(&format!("safe_reg_wow64_backup_{label}"));
            let backup_dir = dir.join("backups");
            let store = InMemoryRegistryStore::new();
            store.insert_dword_view(KEY, "Enabled", 1, RegView::Wow64_32);
            store.insert_value(
                KEY,
                "Path",
                RegData::Sz(r"C:\App32\tool.dll".to_string()),
                RegView::Wow64_32,
            );
            let safe = SafeRegistry::new(Arc::new(store.clone()))
                .with_backup_dir(backup_dir.clone())
                .with_auto_backup(true);

            let rec = match case {
                BackupCase::Key => safe
                    .delete_key_verified(
                        KEY,
                        RegView::Wow64_32,
                        Some(BackupSpec::key(KEY, RegView::Wow64_32, "wow64 key")),
                    )
                    .await
                    .unwrap()
                    .expect("key backup record"),
                BackupCase::DwordValue => safe
                    .set_value_verified(
                        KEY,
                        "Enabled",
                        &RegData::Dword(0),
                        RegView::Wow64_32,
                        Some(BackupSpec::value(
                            KEY,
                            "Enabled",
                            RegView::Wow64_32,
                            "wow64 dword",
                        )),
                    )
                    .await
                    .unwrap()
                    .expect("dword backup record"),
                BackupCase::StringValue => safe
                    .set_value_verified(
                        KEY,
                        "Path",
                        &RegData::Sz(r"C:\App32\fixed.dll".to_string()),
                        RegView::Wow64_32,
                        Some(BackupSpec::value(
                            KEY,
                            "Path",
                            RegView::Wow64_32,
                            "wow64 sz",
                        )),
                    )
                    .await
                    .unwrap()
                    .expect("sz backup record"),
            };

            // Anchor and exported .reg section must both target WOW6432Node so
            // 64-bit `reg import` restores into the 32-bit hive, never 64-bit.
            assert_eq!(rec.key_path, WOW64_CANONICAL, "{label}");
            let content = text_of(&std::fs::read(&rec.file_path).unwrap());
            assert!(
                content.contains(&format!("[{WOW64_CANONICAL}]")),
                "{label}: {content}"
            );
            assert!(
                !content.contains(&format!("[{}]", expand_hive(KEY))),
                "{label}: must not target 64-bit hive: {content}"
            );

            // End-to-end validation through RegBackupManager::restore_key_with.
            let restore_runner = MockCommandRunner::new();
            restore_runner.add_response("reg.exe import", CmdOutput::ok(""));
            let mgr = RegBackupManager::with_dir(backup_dir);
            mgr.restore_key_with(&restore_runner, &rec.file_path)
                .await
                .unwrap_or_else(|e| panic!("{label}: restore_key_with failed: {e}"));
            assert!(
                restore_runner
                    .executed()
                    .iter()
                    .any(|c| c.starts_with("reg.exe import")),
                "{label}: expected reg.exe import"
            );
        }

        // Verify WindowsRegistryStore::via_runner exports the resolved WOW6432Node
        // path directly without `/reg:32` so 64-bit `reg import` restores to WOW6432Node.
        let dir = TempDir::new("safe_reg_wow64_runner_export");
        let backup_dir = dir.join("backups");
        let mock = MockCommandRunner::new();
        let exported = utf16le_bom(&format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{WOW64_CANONICAL}]\r\n\"Enabled\"=dword:00000001\r\n\r\n"
        ));
        mock.add_written_file(format!("reg.exe export {WOW64_CANONICAL}"), 2, exported);
        mock.add_response(
            format!("reg.exe export {WOW64_CANONICAL}"),
            CmdOutput::ok(""),
        );
        mock.add_response("reg.exe delete", CmdOutput::ok(""));
        mock.add_response(
            format!("reg.exe query {KEY} /reg:32"),
            CmdOutput::with_output(1, "", decode_output(MISSING_DE)),
        );
        let safe_runner = SafeRegistry::via_runner(Arc::new(mock.clone()))
            .with_backup_dir(backup_dir.clone())
            .with_auto_backup(true);
        let rec = safe_runner
            .delete_key_verified(
                KEY,
                RegView::Wow64_32,
                Some(BackupSpec::key(KEY, RegView::Wow64_32, "wow64 runner")),
            )
            .await
            .unwrap()
            .expect("runner wow64 backup");
        assert_eq!(rec.key_path, WOW64_CANONICAL);
        let export_cmd = mock
            .executed()
            .into_iter()
            .find(|c| c.starts_with("reg.exe export"))
            .expect("reg.exe export executed");
        assert!(export_cmd.contains(WOW64_CANONICAL), "{export_cmd}");
        assert!(!export_cmd.contains("/reg:32"), "{export_cmd}");

        let restore_runner = MockCommandRunner::new();
        restore_runner.add_response("reg.exe import", CmdOutput::ok(""));
        RegBackupManager::with_dir(backup_dir)
            .restore_key_with(&restore_runner, &rec.file_path)
            .await
            .unwrap();
    }
}
