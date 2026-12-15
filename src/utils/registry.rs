//! Reading the registry through `reg query`.
//!
//! Going through the [`CommandRunner`] keeps a module's registry checks as
//! testable as everything else it asks Windows. `reg` prints key paths, value
//! names, `REG_*` type names and data identically in every display language;
//! only its error messages are translated, and those come with exit code 1,
//! which is all that is read of them.

use crate::utils::cmd::CommandRunner;
use std::time::Duration;

/// One value as `reg query` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValue {
    pub name: String,
    /// `REG_DWORD`, `REG_SZ`, ...
    pub kind: String,
    /// The data as printed: `0x1` for a DWORD, the text for a string.
    pub data: String,
}

impl RegValue {
    /// The value as a number, for `REG_DWORD` and `REG_QWORD`.
    pub fn number(&self) -> Option<u64> {
        let hex = self.data.trim().strip_prefix("0x")?;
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
/// when the key does not exist.
pub async fn query(
    runner: &dyn CommandRunner,
    key: &str,
    recursive: bool,
) -> Result<Option<Vec<RegKeyValues>>, String> {
    let mut args = vec!["query", key];
    if recursive {
        args.push("/s");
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
/// exist.
pub async fn query_value(
    runner: &dyn CommandRunner,
    key: &str,
    name: &str,
) -> Result<Option<RegValue>, String> {
    let out = runner
        .run(
            "reg.exe",
            &["query", key, "/v", name],
            Duration::from_secs(10),
        )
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

fn parse_hive_and_subkey(path: &str) -> Result<(winreg::HKEY, &str), String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let (hive, subkey) = path.split_once('\\').unwrap_or((path, ""));
    let root = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        _ => return Err(format!("{path} is in no registry hive WinMedic reads")),
    };
    Ok((root, subkey))
}

/// The string values (`REG_SZ` and `REG_EXPAND_SZ`) of the key `path`
/// (`HKLM\...` or `HKCU\...`), read from the registry itself; none when the
/// key does not exist. The unnamed default value is left out.
///
/// For data WinMedic judges character by character, such as the path of a
/// program. `reg query` writes into a pipe in the console code page and
/// replaces what that page lacks with `?` or with a look-alike letter:
/// `C:\Users\Łukasz\app.exe` arrives as `C:\Users\Lukasz\app.exe`, a file
/// that does not exist.
pub fn read_string_values(path: &str) -> Result<Vec<RegValue>, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    match winreg::RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ) {
        Ok(key) => Ok(string_values_of(&key)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{path} could not be read: {e}")),
    }
}

/// Read a single `REG_DWORD` value directly from `path\name` via Win32
/// (`winreg`), bypassing `reg.exe`.
///
/// Returns `Ok(None)` when the key or value does not exist or has a non-DWORD
/// type. Used for `DisableRegistryTools`, which causes `reg.exe` itself to
/// refuse every subcommand while Win32 registry APIs remain available.
pub fn read_dword_value(path: &str, name: &str) -> Result<Option<u32>, String> {
    use winreg::enums::KEY_READ;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    match winreg::RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ) {
        Ok(key) => read_dword_from_key(&key, name)
            .map_err(|e| format!("{path}\\{name} could not be read: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{path} could not be read: {e}")),
    }
}

fn read_dword_from_key(key: &winreg::RegKey, name: &str) -> std::io::Result<Option<u32>> {
    use winreg::enums::RegType::REG_DWORD;

    match key.get_raw_value(name) {
        Ok(raw) => {
            if raw.vtype == REG_DWORD
                && let Ok(bytes) = <[u8; 4]>::try_from(raw.bytes.as_ref())
            {
                Ok(Some(u32::from_le_bytes(bytes)))
            } else {
                Ok(None)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Delete a single value `name` under `path` directly via Win32 (`winreg`),
/// bypassing `reg.exe`. Returns `Ok(true)` if deleted or `Ok(false)` if the
/// key or value was already absent.
pub fn delete_reg_value(path: &str, name: &str) -> Result<bool, String> {
    use winreg::enums::KEY_SET_VALUE;

    let (root, subkey) = parse_hive_and_subkey(path)?;
    match winreg::RegKey::predef(root).open_subkey_with_flags(subkey, KEY_SET_VALUE) {
        Ok(key) => delete_value_from_key(&key, name)
            .map_err(|e| format!("{path}\\{name} could not be deleted: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{path} could not be opened for writing: {e}")),
    }
}

fn delete_value_from_key(key: &winreg::RegKey, name: &str) -> std::io::Result<bool> {
    match key.delete_value(name) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Direct Win32 registry access seam bypassing `reg.exe`.
///
/// Allows policy checks and repairs that must function even when
/// `DisableRegistryTools` blocks `reg.exe` to stay 100% testable without
/// touching the host registry.
pub trait DirectRegistry: Send + Sync {
    /// Read a `REG_DWORD` value at `key\name`, or `Ok(None)` if absent.
    fn read_dword(&self, key: &str, name: &str) -> Result<Option<u32>, String>;

    /// Delete value `name` under `key`. Returns `Ok(true)` if removed or
    /// `Ok(false)` if already absent.
    fn delete_value(&self, key: &str, name: &str) -> Result<bool, String>;
}

/// Production [`DirectRegistry`] implementation backed by Win32 (`winreg`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32DirectRegistry;

impl DirectRegistry for Win32DirectRegistry {
    fn read_dword(&self, key: &str, name: &str) -> Result<Option<u32>, String> {
        read_dword_value(key, name)
    }

    fn delete_value(&self, key: &str, name: &str) -> Result<bool, String> {
        delete_reg_value(key, name)
    }
}

/// Format a single `REG_DWORD` value as a UTF-16LE `.reg` backup file (with
/// BOM), identical to `reg export` output, without invoking `reg.exe`.
pub(crate) fn format_dword_reg_export(key_path: &str, value_name: &str, value: u32) -> Vec<u8> {
    let expanded = expand_hive(key_path);
    let escaped = value_name.replace('\\', r"\\").replace('"', r#"\""#);
    let text = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{expanded}]\r\n\"{escaped}\"=dword:{value:08x}\r\n\r\n"
    );
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

/// The named string values directly under `key`, as [`read_string_values`]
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
    for (short, long) in [
        ("HKLM\\", "HKEY_LOCAL_MACHINE\\"),
        ("HKCU\\", "HKEY_CURRENT_USER\\"),
    ] {
        if let Some(rest) = key.strip_prefix(short) {
            return format!("{long}{rest}");
        }
    }
    key.to_string()
}

/// Group Policy key controlling Windows Update behaviour.
pub const WU_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";

/// Whether the policy "Do not include drivers with Windows Updates" is enabled
/// under [`WU_POLICY_KEY`] (`ExcludeWUDriversInQualityUpdate == 1`).
pub fn drivers_excluded_from_updates(wu: &[RegKeyValues]) -> bool {
    find(wu, WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate").and_then(|v| v.number()) == Some(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;

    // Captured on a German Windows 11; see tests/fixtures/README.md.
    const WU_POLICY: &[u8] = include_bytes!("../../tests/fixtures/console/reg_query_wu_policy.bin");
    const WINHTTP: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_winhttp_direct.bin");
    const MISSING_DE: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_missing_key_de.bin");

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

    /// `reg query ... /v` of one value on a German Windows 11.
    const SPLIT_THRESHOLD: &[u8] =
        include_bytes!("../../tests/fixtures/console/reg_query_svchost_split_threshold.bin");
    const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";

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

    /// A value that does not exist gets the same answer as a missing key:
    /// exit code 1 and the message on stderr.
    #[tokio::test]
    async fn a_missing_value_is_none_and_a_runner_failure_an_error() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Missing",
            CmdOutput::with_output(1, "\r\n\r\n", decode_output(MISSING_DE)),
        );
        assert_eq!(query_value(&mock, CONTROL_KEY, "Missing").await, Ok(None));
        // No answer configured: the command could not be run at all.
        assert!(query_value(&mock, CONTROL_KEY, "Other").await.is_err());
    }

    /// A private hive in a temp file, so that no key of this PC is written.
    /// `reg query` of this value on a PC with code page 850 printed
    /// `Lukasz` and `?` for the first two.
    #[test]
    fn string_values_are_read_as_they_are_stored() {
        use winreg::enums::RegType::REG_EXPAND_SZ;

        let dir = std::env::temp_dir().join(format!("winmedic_registry_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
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

        drop((key, root));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Run key of this PC is read without starting `reg.exe`; a key
    /// that does not exist has no values. Only reads.
    #[test]
    fn a_key_is_read_from_the_registry_and_a_missing_one_is_empty() {
        let run = read_string_values(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run");
        assert!(run.is_ok(), "{run:?}");
        assert_eq!(
            read_string_values(r"HKCU\Software\WinMedic-no-such-key"),
            Ok(Vec::new())
        );
        assert!(read_string_values(r"HKU\.DEFAULT").is_err());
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
    async fn access_denied_and_syntax_errors_on_exit_1_return_err() {
        for err_text in [
            "ERROR: Access is denied.",
            "FEHLER: Zugriff verweigert",
            "ERROR: Invalid syntax.",
            "ERROR: Invalid key name.",
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("reg.exe", CmdOutput::with_output(1, "", err_text));
            let res = query(&mock, r"HKLM\SECURITY\SAM", false).await;
            assert!(
                res.is_err(),
                "{err_text} must not be treated as missing key"
            );

            let val_res = query_value(&mock, r"HKLM\SECURITY\SAM", "Secret").await;
            assert!(
                val_res.is_err(),
                "{err_text} must not be treated as missing value"
            );
        }
    }

    #[tokio::test]
    async fn disable_registry_tools_errors_in_multiple_locales_return_err() {
        for err_text in [
            "ERROR: Registry editing has been disabled by your administrator.",
            "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
            "ERREUR : La modification du Registre a été désactivée par votre administrateur.",
            "ERROR: El administrador ha deshabilitado la modificación del Registro.",
            "ОШИБКА: Редактирование реестра запрещено администратором.",
            "エラー: レジストリ編集は、管理者によって使用不可にされています。",
            "错误: 注册表编辑已被管理员禁用。",
            "오류: 관리자가 레지스트리 편집을 사용하지 않도록 설정했습니다.",
            "ERROR: Error accessing the registry.",
        ] {
            // Delivered on stderr
            let mock_stderr = MockCommandRunner::new();
            mock_stderr.add_response("reg.exe", CmdOutput::with_output(1, "", err_text));
            assert!(
                query(&mock_stderr, r"HKCU\SOFTWARE\Microsoft\Windows", false)
                    .await
                    .is_err(),
                "stderr '{err_text}' must return Err from query"
            );
            assert!(
                query_value(
                    &mock_stderr,
                    r"HKCU\SOFTWARE\Microsoft\Windows",
                    "DisableRegistryTools"
                )
                .await
                .is_err(),
                "stderr '{err_text}' must return Err from query_value"
            );

            // Delivered on stdout
            let mock_stdout = MockCommandRunner::new();
            mock_stdout.add_response("reg.exe", CmdOutput::with_output(1, err_text, ""));
            assert!(
                query(&mock_stdout, r"HKCU\SOFTWARE\Microsoft\Windows", false)
                    .await
                    .is_err(),
                "stdout '{err_text}' must return Err from query"
            );
        }
    }

    #[test]
    fn dword_read_delete_and_reg_export_work_on_private_app_hive() {
        let dir =
            std::env::temp_dir().join(format!("winmedic_registry_dword_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = winreg::RegKey::load_app_key(dir.join("policy.dat"), false).unwrap();
        let (key, _) = root.create_subkey("System").unwrap();

        assert_eq!(
            read_dword_from_key(&key, "DisableRegistryTools").unwrap(),
            None
        );
        key.set_value("DisableRegistryTools", &2u32).unwrap();
        key.set_value("NotADword", &"hello").unwrap();

        assert_eq!(
            read_dword_from_key(&key, "DisableRegistryTools").unwrap(),
            Some(2)
        );
        assert_eq!(read_dword_from_key(&key, "NotADword").unwrap(), None);

        assert!(delete_value_from_key(&key, "DisableRegistryTools").unwrap());
        assert_eq!(
            read_dword_from_key(&key, "DisableRegistryTools").unwrap(),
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

        drop((key, root));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
