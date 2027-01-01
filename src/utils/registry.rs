//! Transactional Windows registry access (`SafeRegistry`) backed by
//! [`RegistryStore`]: [`WindowsRegistryStore::live`] (Win32) and
//! [`InMemoryRegistryStore`] (tests).

use crate::safety::reg_backup::{BackupRecord, RegBackupManager, default_backup_dir};
use crate::utils::cmd::CommandRunner;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Shared between `safety::reg_backup` and `modules::shell_extensions`.
pub const SHELL_EXTENSIONS_BLOCKED_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

/// Prefix marking WinMedic-owned blocks so rollback preserves third-party entries.
pub const SHELL_EXTENSIONS_BLOCKED_PREFIX: &str = "Blocked by WinMedic: ";

pub const WU_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValue {
    pub name: String,
    pub kind: String,
    /// `0x...` for DWORD/QWORD, `\0`-joined for `REG_MULTI_SZ`, lowercase hex for `REG_BINARY`.
    pub data: String,
}

impl RegValue {
    pub fn number(&self) -> Option<u64> {
        let trimmed = self.data.trim();
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))?;
        u64::from_str_radix(hex, 16).ok()
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RegView {
    #[default]
    Default,
    /// Explicit 64-bit view (`KEY_WOW64_64KEY`).
    Wow64_64,
    /// Explicit 32-bit view (`KEY_WOW64_32KEY`).
    Wow64_32,
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupSpec {
    Key {
        key: String,
        view: RegView,
        description: String,
    },
    KeyIfExists {
        key: String,
        view: RegView,
        description: String,
    },
    /// For `REG_DWORD`, formats UTF-16LE `.reg` bytes directly without `reg.exe`.
    Value {
        key: String,
        name: String,
        view: RegView,
        description: String,
    },
    ValueOrKey {
        key: String,
        name: String,
        view: RegView,
        description: String,
    },
}

impl BackupSpec {
    pub fn key(k: impl Into<String>, view: RegView, d: impl Into<String>) -> Self {
        Self::Key {
            key: k.into(),
            view,
            description: d.into(),
        }
    }
    pub fn key_if_exists(k: impl Into<String>, view: RegView, d: impl Into<String>) -> Self {
        Self::KeyIfExists {
            key: k.into(),
            view,
            description: d.into(),
        }
    }
    pub fn value(
        k: impl Into<String>,
        n: impl Into<String>,
        view: RegView,
        d: impl Into<String>,
    ) -> Self {
        Self::Value {
            key: k.into(),
            name: n.into(),
            view,
            description: d.into(),
        }
    }
    pub fn value_or_key(
        k: impl Into<String>,
        n: impl Into<String>,
        view: RegView,
        d: impl Into<String>,
    ) -> Self {
        Self::ValueOrKey {
            key: k.into(),
            name: n.into(),
            view,
            description: d.into(),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// Pre-mutation backup failed; zero mutations were performed.
    BackupFailed {
        target: String,
        reason: String,
    },
    ReadFailed {
        target: String,
        reason: String,
    },
    WriteFailed {
        key: String,
        value: Option<String>,
        reason: String,
    },
    DeleteFailed {
        key: String,
        value: Option<String>,
        reason: String,
    },
    VerifyReadFailed {
        key: String,
        value: Option<String>,
        reason: String,
    },
    VerifyMismatch {
        key: String,
        value: Option<String>,
        expected: String,
        actual: String,
    },
    StillPresent {
        key: String,
        value: Option<String>,
    },
    MutationFailed {
        reason: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackupFailed { target, reason } => write!(
                f,
                "Aborted: the registry backup of '{target}' failed ({reason}). Nothing was changed."
            ),
            Self::ReadFailed { target, reason } => write!(f, "Could not read '{target}': {reason}"),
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

/// Parse the output of `reg query <key> [/v name] [/s]` (used by offline hives & backup rollback).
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

/// True when `reg.exe` exit code 1 indicates access denied, policy lock, or syntax/hive error
/// rather than a missing key/value (so callers fail closed instead of assuming "missing").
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

async fn run_reg_query(
    runner: &dyn CommandRunner,
    key: &str,
    extra_args: &[&str],
    label: &str,
) -> Result<Option<String>, String> {
    let mut args = Vec::with_capacity(2 + extra_args.len());
    args.push("query");
    args.push(key);
    args.extend_from_slice(extra_args);
    let out = runner
        .run("reg.exe", &args, Duration::from_secs(10))
        .await?;
    match out.exit_code {
        Some(0) => Ok(Some(out.stdout)),
        Some(1) if !is_reg_fatal_error(&out.stderr) && !is_reg_fatal_error(&out.stdout) => Ok(None),
        code => Err(format!(
            "reg query {label} failed (exit code {code:?}): {}",
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        )),
    }
}

/// Query `key` via `reg.exe` (used by offline loaded hives and backup rollback).
pub async fn query(
    runner: &dyn CommandRunner,
    key: &str,
    recursive: bool,
) -> Result<Option<Vec<RegKeyValues>>, String> {
    let extra: &[&str] = if recursive { &["/s"] } else { &[] };
    Ok(run_reg_query(runner, key, extra, key)
        .await?
        .map(|stdout| parse_reg_query(&stdout)))
}

/// Query one value via `reg.exe` (used by offline loaded hives and backup rollback).
pub async fn query_value(
    runner: &dyn CommandRunner,
    key: &str,
    name: &str,
) -> Result<Option<RegValue>, String> {
    let label = format!("{key} /v {name}");
    Ok(run_reg_query(runner, key, &["/v", name], &label)
        .await?
        .and_then(|stdout| find(&parse_reg_query(&stdout), key, name).cloned()))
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

fn decode_winreg_value(name: String, raw: &winreg::RegValue) -> Result<RegValue, String> {
    use winreg::enums::RegType::{
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
    };
    use winreg::types::FromRegValue;

    let (kind, data) = match &raw.vtype {
        REG_DWORD => {
            let bytes = <[u8; 4]>::try_from(raw.bytes.as_ref())
                .map_err(|_| format!("{name} is not a 4-byte REG_DWORD"))?;
            (
                "REG_DWORD".to_string(),
                format!("0x{:x}", u32::from_le_bytes(bytes)),
            )
        }
        REG_QWORD => {
            let bytes = <[u8; 8]>::try_from(raw.bytes.as_ref())
                .map_err(|_| format!("{name} is not an 8-byte REG_QWORD"))?;
            (
                "REG_QWORD".to_string(),
                format!("0x{:x}", u64::from_le_bytes(bytes)),
            )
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
        REG_BINARY => (
            "REG_BINARY".to_string(),
            raw.bytes.iter().map(|b| format!("{b:02x}")).collect(),
        ),
        other => (format!("{other:?}"), String::new()),
    };
    Ok(RegValue { name, kind, data })
}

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

#[cfg(test)]
pub(crate) fn read_all_values_from_regkey(key: &winreg::RegKey) -> Vec<RegValue> {
    key.enum_values()
        .flatten()
        .filter_map(|(name, raw)| decode_winreg_value(name, &raw).ok())
        .collect()
}

fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn encode_multi_sz_utf16le(parts: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in parts {
        if !part.is_empty() {
            bytes.extend(part.encode_utf16().flat_map(u16::to_le_bytes));
            bytes.extend_from_slice(&[0, 0]);
        }
    }
    bytes.extend_from_slice(if bytes.is_empty() {
        &[0, 0, 0, 0]
    } else {
        &[0, 0]
    });
    bytes
}

fn encode_winreg_value(data: &RegData) -> winreg::RegValue<'_> {
    use winreg::enums::RegType::{
        REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
    };
    let (bytes, vtype) = match data {
        RegData::Dword(n) => (n.to_le_bytes().to_vec(), REG_DWORD),
        RegData::Qword(n) => (n.to_le_bytes().to_vec(), REG_QWORD),
        RegData::Sz(s) => (encode_utf16le_nul(s), REG_SZ),
        RegData::ExpandSz(s) => (encode_utf16le_nul(s), REG_EXPAND_SZ),
        RegData::MultiSz(parts) => (encode_multi_sz_utf16le(parts), REG_MULTI_SZ),
        RegData::Binary(b) => (b.clone(), REG_BINARY),
    };
    winreg::RegValue {
        bytes: bytes.into(),
        vtype,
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

/// Fail the whole query if any value/subkey is unreadable so checks never report partial trees clean.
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

/// Delete deepest-first via `RegDeleteKeyExW` so keys denying `KEY_SET_VALUE` still delete.
fn delete_key_tree(parent: &winreg::RegKey, leaf: &str, view_flags: u32) -> std::io::Result<()> {
    use winreg::enums::{KEY_READ, REG_OPTION_OPEN_LINK};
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
    for (hive, subkey) in [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID"),
        (HKEY_CURRENT_USER, r"Software\Classes\CLSID"),
    ] {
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

/// Format a single `REG_DWORD` value as UTF-16LE `.reg` bytes without invoking `reg.exe`.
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
        RegData::ExpandSz(s) => format!("hex(2):{}", format_hex_bytes(&encode_utf16le_nul(s))),
        RegData::MultiSz(parts) => format!(
            "hex(7):{}",
            format_hex_bytes(&encode_multi_sz_utf16le(parts))
        ),
        RegData::Binary(b) => format!("hex:{}", format_hex_bytes(b)),
    };
    format!("{lhs}={rhs}")
}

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
            (!name.is_empty()).then(|| {
                Some(RegValue {
                    name,
                    kind: kind.to_string(),
                    data: String::from_reg_value(&value).ok()?,
                })
            })?
        })
        .collect()
}

pub fn find<'a>(keys: &'a [RegKeyValues], key: &str, name: &str) -> Option<&'a RegValue> {
    let wanted = expand_hive(key);
    keys.iter()
        .find(|k| expand_hive(&k.key).eq_ignore_ascii_case(&wanted))
        .and_then(|k| k.value(name))
}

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
            .is_some_and(|p| p.eq_ignore_ascii_case(short))
        {
            return format!("{long}{}", &trimmed[short.len()..]);
        }
    }
    trimmed.to_string()
}

/// Apply WOW64 redirection when `view == RegView::Wow64_32` targets `HKLM\SOFTWARE\...`.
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

/// Canonical `.reg` export/backup path so 64-bit `reg import` restores 32-bit hives unambiguously.
pub(crate) fn canonical_key_for_view(key: &str, view: RegView) -> String {
    if view == RegView::Wow64_32 {
        resolve_view_path(key, view)
    } else {
        key.trim_end_matches('\\').to_string()
    }
}

pub fn drivers_excluded_from_updates(wu: &[RegKeyValues]) -> bool {
    find(wu, WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate").and_then(|v| v.number()) == Some(1)
}

#[async_trait::async_trait]
pub trait RegistryStore: Send + Sync {
    async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, String>;

    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String>;

    /// Distinguishes missing key (`Ok(None)`) from key without default (`Ok(Some(None))`).
    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String>;

    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String>;

    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String>;

    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String>;

    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String>;

    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String>;

    /// Return `(clsid, InprocServer32 default)` pairs across HKLM and HKCU; callers filter by `dll_name`.
    async fn find_clsid_inproc_servers(
        &self,
        dll_name: &str,
    ) -> Result<Vec<(String, String)>, String>;

    fn is_live_host(&self) -> bool {
        false
    }
}

/// Production Win32 (`winreg`) registry adapter; uses `runner` only for `reg.exe export`.
pub struct WindowsRegistryStore {
    runner: Arc<dyn CommandRunner>,
}

impl WindowsRegistryStore {
    pub fn live(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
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
        let owned_key = key.to_string();
        tokio::task::spawn_blocking(move || query_key_win32(&owned_key, view, recursive))
            .await
            .map_err(|e| format!("Registry key query task failed: {e}"))?
    }

    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String> {
        let owned_key = key.to_string();
        let owned_target = match target {
            ValueTarget::Named(name) => OwnedValueTarget::Named(name.to_string()),
            ValueTarget::Default => OwnedValueTarget::Default,
        };
        tokio::task::spawn_blocking(move || {
            read_value_win32(&owned_key, owned_target.as_target(), view)
        })
        .await
        .map_err(|e| format!("Registry value read task failed: {e}"))?
    }

    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String> {
        let owned_key = key.to_string();
        tokio::task::spawn_blocking(move || read_default_value_state_win32(&owned_key, view))
            .await
            .map_err(|e| format!("Registry default value read task failed: {e}"))?
    }

    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String> {
        let owned_key = key.to_string();
        tokio::task::spawn_blocking(move || read_string_values_win32(&owned_key, view))
            .await
            .map_err(|e| format!("Registry string values read task failed: {e}"))?
    }

    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String> {
        let owned_key = key.to_string();
        let owned_target = match target {
            ValueTarget::Named(name) => OwnedValueTarget::Named(name.to_string()),
            ValueTarget::Default => OwnedValueTarget::Default,
        };
        let owned_data = data.clone();
        tokio::task::spawn_blocking(move || {
            set_value_win32(&owned_key, owned_target.as_target(), &owned_data, view)
        })
        .await
        .map_err(|e| format!("Registry write task failed: {e}"))?
    }

    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String> {
        let owned_key = key.to_string();
        let owned_target = match target {
            ValueTarget::Named(name) => OwnedValueTarget::Named(name.to_string()),
            ValueTarget::Default => OwnedValueTarget::Default,
        };
        tokio::task::spawn_blocking(move || {
            delete_value_win32(&owned_key, owned_target.as_target(), view)
        })
        .await
        .map_err(|e| format!("Registry delete value task failed: {e}"))?
    }

    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String> {
        let owned_key = key.to_string();
        tokio::task::spawn_blocking(move || delete_key_win32(&owned_key, view))
            .await
            .map_err(|e| format!("Registry delete key task failed: {e}"))?
    }

    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String> {
        let export_key = canonical_key_for_view(key, view);
        let dest = dest_file.to_string_lossy().into_owned();
        let output = self
            .runner
            .run(
                "reg.exe",
                &["export", export_key.as_str(), dest.as_str(), "/y"],
                Duration::from_secs(15),
            )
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
        _dll_name: &str,
    ) -> Result<Vec<(String, String)>, String> {
        tokio::task::spawn_blocking(read_clsid_pairs_win32)
            .await
            .map_err(|e| format!("CLSID enumeration failed: {e}"))?
    }

    fn is_live_host(&self) -> bool {
        true
    }
}

#[path = "registry_memory.rs"]
mod memory;
pub use memory::{InMemoryRegistryStore, RecordedDelete, RecordedWrite};

/// Guarantees backup-before-mutate ordering, WOW64 view selection, and read-back verification.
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

    pub fn configured(
        store: Arc<dyn RegistryStore>,
        auto_backup: bool,
        backup_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            store,
            backup_dir: backup_dir.into(),
            auto_backup,
        }
    }

    #[cfg(test)]
    pub fn for_test(
        store: &InMemoryRegistryStore,
        auto_backup: bool,
        backup_dir: Option<&Path>,
    ) -> Self {
        let mut r = Self::new(Arc::new(store.clone())).with_auto_backup(auto_backup);
        if let Some(dir) = backup_dir {
            r = r.with_backup_dir(dir.to_path_buf());
        }
        r
    }

    pub fn live(runner: Arc<dyn CommandRunner>) -> Self {
        Self::new(Arc::new(WindowsRegistryStore::live(runner)))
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

    /// Query `key` non-recursively and return the matching entry (case-insensitive, hive-expanded).
    pub async fn query_key_exact(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<RegKeyValues>, RegistryError> {
        let wanted = expand_hive(key);
        Ok(self.query_key(key, view, false).await?.and_then(|keys| {
            keys.into_iter()
                .find(|k| expand_hive(&k.key).eq_ignore_ascii_case(&wanted))
        }))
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
                if self
                    .store
                    .query_key(key, *view, false)
                    .await
                    .map_err(map_err)?
                    .is_none()
                {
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
                let exists = self
                    .store
                    .read_value(key, ValueTarget::Named(name), *view)
                    .await
                    .map_err(map_err)?
                    .is_some();
                if exists {
                    mgr.export_value_with_store(&*self.store, key, name, *view, description)
                        .await
                } else {
                    mgr.export_key_with_store(&*self.store, key, *view, description)
                        .await
                }
                .map(Some)
                .map_err(map_err)
            }
        }
    }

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

    pub async fn set_value_verified(
        &self,
        key: &str,
        name: &str,
        data: &RegData,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let op = SetValueOp::named(key, name, data.clone(), view);
        Ok(self
            .set_values_verified(&[op], backup.as_slice())
            .await?
            .into_iter()
            .next())
    }

    pub async fn set_default_value_verified(
        &self,
        key: &str,
        data: &RegData,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let op = SetValueOp::default_value(key, data.clone(), view);
        Ok(self
            .set_values_verified(&[op], backup.as_slice())
            .await?
            .into_iter()
            .next())
    }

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

    pub async fn delete_value_verified(
        &self,
        key: &str,
        name: &str,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let op = DeleteValueOp::new(key, name, view);
        Ok(self
            .delete_values_verified(&[op], backup.as_slice())
            .await?
            .into_iter()
            .next())
    }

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

    pub async fn delete_key_verified(
        &self,
        key: &str,
        view: RegView,
        backup: Option<BackupSpec>,
    ) -> Result<Option<BackupRecord>, RegistryError> {
        let records = self.backup_all(backup.as_slice()).await?;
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

    pub async fn run_with_backups<T, F, Fut>(
        &self,
        backups: &[BackupSpec],
        mutate: F,
    ) -> Result<(Vec<BackupRecord>, T), RegistryError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, crate::utils::error::OpError>>,
    {
        let records = self.backup_all(backups).await?;
        let value = mutate()
            .await
            .map_err(|reason| RegistryError::MutationFailed {
                reason: reason.into(),
            })?;
        Ok((records, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::test_support::text_of;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use crate::utils::test_tmp::TempDir;

    const WU_POLICY: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_wu_policy.bin");
    const WINHTTP: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_winhttp_direct.bin");
    const MISSING_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_missing_key_de.bin");
    const SPLIT_THRESHOLD: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_svchost_split_threshold.bin");
    const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";

    #[test]
    fn delete_tree_and_unreadable_tree_behave_safely_on_app_hive() {
        use winreg::enums::RegType::REG_DWORD;
        let dir = TempDir::new("registry_app_hive");
        let root = winreg::RegKey::load_app_key(dir.join("run.dat"), false).unwrap();
        let (key, _) = root.create_subkey("UserChoice").unwrap();
        key.set_value("ProgId", &"broken").unwrap();
        key.create_subkey(r"Below\Deeper").unwrap();
        root.create_subkey("Beside").unwrap();
        drop(key);

        delete_key_tree(&root, "UserChoice", 0).unwrap();
        assert!(root.open_subkey("UserChoice").is_err());
        assert!(root.open_subkey("Beside").is_ok());
        assert_eq!(
            delete_key_tree(&root, "UserChoice", 0).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        let (below, _) = root.create_subkey(r"Tree\Below").unwrap();
        let tree = root.open_subkey("Tree").unwrap();
        let read = |rec| {
            let mut out = Vec::new();
            collect_key_win32(&tree, "Tree".into(), 0, rec, &mut out).map(|()| out.len())
        };
        assert_eq!(read(true), Ok(2));
        below
            .set_raw_value(
                "Broken",
                &winreg::RegValue {
                    bytes: vec![1, 0, 0].into(),
                    vtype: REG_DWORD,
                },
            )
            .unwrap();
        assert!(read(true).is_err());
        assert_eq!(read(false), Ok(1));
    }

    #[test]
    fn app_hive_utf16_strings_dword_delete_and_reg_export() {
        let dir = TempDir::new("registry_hive_vals");
        let root = winreg::RegKey::load_app_key(dir.join("vals.dat"), false).unwrap();
        let (key, _) = root.create_subkey("System").unwrap();
        let program = "\"C:\\Users\\\u{141}ukasz\\\u{20ac} \u{65e5}\u{672c}\\tool.exe\"";
        key.set_value("Tool", &program).unwrap();
        key.set_value("", &"default").unwrap();
        key.set_value("DisableRegistryTools", &2u32).unwrap();

        assert_eq!(string_values_of(&key).len(), 1);
        assert_eq!(string_values_of(&key)[0].data, program);
        assert_eq!(
            read_value_from_regkey(&key, "DisableRegistryTools")
                .unwrap()
                .and_then(|v| v.number()),
            Some(2)
        );
        assert!(delete_value_from_key(&key, "DisableRegistryTools").unwrap());
        assert!(!delete_value_from_key(&key, "DisableRegistryTools").unwrap());

        let exported = format_dword_reg_export(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "DisableRegistryTools",
            2,
        );
        assert_eq!(&exported[..2], b"\xFF\xFE");
        let text = text_of(&exported);
        assert!(text.contains(
            r"[HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]"
        ));
        assert!(text.contains(r#""DisableRegistryTools"=dword:00000002"#));
    }

    #[test]
    fn parse_reg_query_and_find_cover_fixtures_and_edge_cases() {
        let wu = parse_reg_query(&decode_output(WU_POLICY));
        assert!(drivers_excluded_from_updates(&wu) && !drivers_excluded_from_updates(&[]));
        assert!(find(&wu, WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate").is_some());

        let wh = parse_reg_query(&decode_output(WINHTTP));
        let bin = wh[0].value("WinHttpSettings").unwrap();
        assert_eq!((bin.kind.as_str(), bin.data.len()), ("REG_BINARY", 40));

        let custom = parse_reg_query(
            "\r\nHKEY_CURRENT_USER\\Software\\X\r\n    My Value    REG_SZ    a  b\r\n    Empty    REG_SZ    \r\n",
        );
        assert_eq!(custom[0].value("My Value").unwrap().data, "a  b");
        assert_eq!(custom[0].value("Empty").unwrap().data, "");
    }

    #[tokio::test]
    async fn offline_reg_query_handles_ok_missing_and_fatal_errors() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v SvcHostSplitThresholdInKB",
            CmdOutput::ok(decode_output(SPLIT_THRESHOLD)),
        );
        mock.add_response(
            "/v Missing",
            CmdOutput::with_output(1, "", decode_output(MISSING_DE)),
        );
        let val = query_value(&mock, CONTROL_KEY, "SvcHostSplitThresholdInKB")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(val.number(), Some(3_670_016));
        assert_eq!(query_value(&mock, CONTROL_KEY, "Missing").await, Ok(None));

        for err_text in [
            "ERROR: Access is denied.",
            "FEHLER: Zugriff verweigert",
            "ERROR: Registry editing has been disabled by your administrator.",
            "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
            "ERROR: Invalid syntax.",
        ] {
            let denied = MockCommandRunner::new();
            denied.add_response("reg.exe", CmdOutput::with_output(1, "", err_text));
            assert!(
                query(&denied, r"HKLM\SECURITY\SAM", false).await.is_err(),
                "{err_text}"
            );
            assert!(
                query_value(&denied, r"HKLM\SECURITY\SAM", "X")
                    .await
                    .is_err(),
                "{err_text}"
            );
        }
    }

    #[tokio::test]
    async fn safe_registry_wow64_views_isolation_and_export_path() {
        const KEY_64: &str = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
        const KEY_32: &str = r"HKLM\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers";
        const WOW64_CANONICAL: &str =
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Khronos\Vulkan\Drivers";

        let store = InMemoryRegistryStore::new();
        let safe = SafeRegistry::new(Arc::new(store.clone())).with_auto_backup(false);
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

        for (key, name, view, want) in [
            (KEY_64, "icd64.json", RegView::Wow64_64, Some(0)),
            (KEY_64, "icd32.json", RegView::Wow64_64, None),
            (KEY_64, "icd32.json", RegView::Wow64_32, Some(0)),
            (KEY_64, "icd64.json", RegView::Wow64_32, None),
            (KEY_32, "icd32.json", RegView::Wow64_64, Some(0)),
        ] {
            assert_eq!(safe.read_dword(key, name, view).await.unwrap(), want);
        }

        // Sticky delete catches undeleted WOW64_32 key; normal delete succeeds.
        store.make_delete_sticky(KEY_64, None, RegView::Wow64_32);
        assert!(matches!(
            safe.delete_key_verified(KEY_64, RegView::Wow64_32, None)
                .await,
            Err(RegistryError::StillPresent { value: None, .. })
        ));
        safe.delete_value_verified(KEY_32, "icd32.json", RegView::Wow64_64, None)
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

        // Live store exports resolved WOW6432Node path without `/reg:32`.
        let dir = TempDir::new("safe_reg_wow64_export");
        let mock = MockCommandRunner::new();
        mock.add_response(
            format!("reg.exe export {WOW64_CANONICAL}"),
            CmdOutput::ok(""),
        );
        WindowsRegistryStore::live(Arc::new(mock.clone()))
            .export_key_to_file(KEY_64, &dir.join("out.reg"), RegView::Wow64_32)
            .await
            .unwrap();
        let cmd = &mock.executed()[0];
        assert!(
            cmd.contains(WOW64_CANONICAL) && !cmd.contains("/reg:32"),
            "{cmd}"
        );
    }

    #[tokio::test]
    async fn safe_registry_backup_failure_aborts_and_readback_catches_faults() {
        const KEY_A: &str =
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{1}";
        const KEY_B: &str =
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{1}";

        for (label, fail_pat) in [
            ("set", "tcpip"),
            ("del_val", "tcpip"),
            ("del_key", "tcpip"),
            ("ipv6", "tcpip6"),
        ] {
            let dir = TempDir::new(&format!("safe_reg_abort_{label}"));
            let store = InMemoryRegistryStore::new();
            store.insert_sz(KEY_A, "NameServer", "1.1.1.1");
            store.insert_sz(KEY_B, "NameServer", "2606:4700:4700::1111");
            store.fail_exports_matching(fail_pat, "export failed");
            let safe = SafeRegistry::new(Arc::new(store.clone()))
                .with_backup_dir(dir.join("backups"))
                .with_auto_backup(true);
            let mut ran = false;
            let err = match label {
                "set" => safe
                    .set_value_verified(
                        KEY_A,
                        "NameServer",
                        &RegData::Sz(String::new()),
                        RegView::Default,
                        Some(BackupSpec::key(KEY_A, RegView::Default, "set")),
                    )
                    .await
                    .unwrap_err(),
                "del_val" => safe
                    .delete_value_verified(
                        KEY_A,
                        "NameServer",
                        RegView::Default,
                        Some(BackupSpec::key(KEY_A, RegView::Default, "dv")),
                    )
                    .await
                    .unwrap_err(),
                "del_key" => safe
                    .delete_key_verified(
                        KEY_A,
                        RegView::Default,
                        Some(BackupSpec::key(KEY_A, RegView::Default, "dk")),
                    )
                    .await
                    .unwrap_err(),
                _ => safe
                    .run_with_backups(
                        &[
                            BackupSpec::key(KEY_A, RegView::Default, "v4"),
                            BackupSpec::key(KEY_B, RegView::Default, "v6"),
                        ],
                        || {
                            ran = true;
                            async { Ok(()) }
                        },
                    )
                    .await
                    .unwrap_err(),
            };
            assert!(
                matches!(err, RegistryError::BackupFailed { .. }),
                "{label}: {err:?}"
            );
            assert!(
                !ran && store.recorded_writes().is_empty() && store.recorded_deletes().is_empty()
            );
        }

        // Readback verification: sticky write, verify read I/O failure, sticky value delete.
        const KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        let (store, io_store, del_store) = (
            InMemoryRegistryStore::new(),
            InMemoryRegistryStore::new(),
            InMemoryRegistryStore::new(),
        );
        store.insert_dword_view(KEY, "EnableLUA", 0, RegView::Wow64_64);
        store.make_write_sticky(KEY, Some("EnableLUA"), RegView::Wow64_64);
        io_store.insert_dword_view(KEY, "EnableLUA", 0, RegView::Wow64_64);
        io_store.fail_verify_read_after_mutation("denied");
        del_store.insert_dword(KEY, "DisableRegistryTools", 2);
        del_store.make_delete_sticky(KEY, Some("DisableRegistryTools"), RegView::Default);
        let mk = |s| SafeRegistry::new(Arc::new(s)).with_auto_backup(false);
        let (s1, s2, s3) = (mk(store), mk(io_store), mk(del_store));
        let one = RegData::Dword(1);
        assert!(matches!(
            s1.set_value_verified(KEY, "EnableLUA", &one, RegView::Wow64_64, None)
                .await,
            Err(RegistryError::VerifyMismatch { .. })
        ));
        assert!(matches!(
            s2.set_value_verified(KEY, "EnableLUA", &one, RegView::Wow64_64, None)
                .await,
            Err(RegistryError::VerifyReadFailed { .. })
        ));
        assert!(matches!(
            s3.delete_value_verified(KEY, "DisableRegistryTools", RegView::Default, None)
                .await,
            Err(RegistryError::StillPresent { value: Some(_), .. })
        ));
    }

    #[tokio::test]
    async fn safe_registry_default_value_wow64_backup_and_9225b8d_rollback() {
        let dir = TempDir::new("safe_reg_rollback");
        let backup_dir = dir.join("backups");
        let store = InMemoryRegistryStore::new();
        const HAD: &str = "{11111111-0000-0000-0000-000000000000}";
        const ADDED: &str = "{22222222-0000-0000-0000-000000000000}";
        const FOREIGN: &str = "{33333333-0000-0000-0000-000000000000}";
        let blocked = SHELL_EXTENSIONS_BLOCKED_KEY;
        store.insert_sz(
            blocked,
            HAD,
            format!("{SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL"),
        );
        store.insert_sz(blocked, FOREIGN, "");
        let safe = SafeRegistry::new(Arc::new(store.clone())).with_backup_dir(backup_dir.clone());
        let records = safe
            .set_values_verified(
                &[SetValueOp::named(
                    blocked,
                    ADDED,
                    RegData::Sz(format!("{SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL")),
                    RegView::Default,
                )],
                &[BackupSpec::key_if_exists(
                    blocked,
                    RegView::Default,
                    "block NEW.DLL",
                )],
            )
            .await
            .unwrap();
        let long_key = expand_hive(blocked);
        let q = format!(
            "\r\n{long_key}\r\n    {HAD}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL\r\n    {ADDED}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL\r\n    {FOREIGN}    REG_SZ    \r\n\r\n"
        );
        let rb = MockCommandRunner::new();
        rb.add_response("reg.exe import", CmdOutput::ok(""));
        rb.add_response("reg.exe query", CmdOutput::ok(q));
        rb.add_response("reg.exe delete", CmdOutput::ok(""));
        RegBackupManager::with_dir(backup_dir)
            .restore_key_with(&rb, &records[0].file_path)
            .await
            .unwrap();
        let dels: Vec<_> = rb
            .executed()
            .into_iter()
            .filter(|c| c.starts_with("reg.exe delete"))
            .collect();
        assert_eq!(dels, [format!("reg.exe delete {blocked} /v {ADDED} /f")]);

        // Default value state progression & WOW64_32 backup canonicalization.
        const DEF: &str = r"HKLM\SOFTWARE\Classes\exefile\shell\open\command";
        assert_eq!(
            safe.read_default_value_state(DEF, RegView::Default)
                .await
                .unwrap(),
            None
        );
        store.create_key(DEF, RegView::Default);
        assert_eq!(
            safe.read_default_value_state(DEF, RegView::Default)
                .await
                .unwrap(),
            Some(None)
        );
        safe.set_default_value_verified(
            DEF,
            &RegData::Sz(r#""%1" %*"#.into()),
            RegView::Default,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            safe.read_default_value_state(DEF, RegView::Default)
                .await
                .unwrap()
                .flatten()
                .unwrap()
                .data,
            r#""%1" %*"#
        );

        const WKEY: &str = r"HKLM\SOFTWARE\WinMedicWow64BackupTest";
        const WCANON: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\WinMedicWow64BackupTest";
        store.insert_dword_view(WKEY, "Enabled", 1, RegView::Wow64_32);
        let bak = BackupSpec::value(WKEY, "Enabled", RegView::Wow64_32, "wow64");
        let rec = safe
            .set_value_verified(
                WKEY,
                "Enabled",
                &RegData::Dword(0),
                RegView::Wow64_32,
                Some(bak),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.key_path, WCANON);
        assert!(text_of(&std::fs::read(&rec.file_path).unwrap()).contains(&format!("[{WCANON}]")));
    }
}
