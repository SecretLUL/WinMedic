use crate::modules::shell_folders::expand_percent_vars;
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::registry::{self, RegKeyValues};
use std::path::Path;

/// Queried via `reg query` instead of `netsh winsock show catalog`, which loads ~20 DLLs and timed out under DISM I/O.
pub(super) const WINSOCK_CATALOG: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinsockProvider {
    pub path: String,
    pub for_32_bit: bool,
}

/// Returns `None` if the catalog key is missing or an entry lacks a readable path (unchecked, not corrupt).
pub fn winsock_catalog_providers(keys: &[RegKeyValues]) -> Option<Vec<WinsockProvider>> {
    let catalog = registry::expand_hive(WINSOCK_CATALOG);
    if !keys.iter().any(|k| k.key.eq_ignore_ascii_case(&catalog)) {
        return None;
    }
    let (c64, c32) = (
        format!(r"{catalog}\Catalog_Entries64"),
        format!(r"{catalog}\Catalog_Entries"),
    );
    let mut providers = Vec::new();
    for key in keys {
        let Some((parent, _)) = key.key.rsplit_once('\\') else {
            continue;
        };
        let for_32_bit = if parent.eq_ignore_ascii_case(&c64) {
            false
        } else if parent.eq_ignore_ascii_case(&c32) {
            true
        } else {
            continue;
        };
        let packed = key
            .value("PackedCatalogItem")
            .filter(|v| v.kind == "REG_BINARY")?;
        providers.push(WinsockProvider {
            path: packed_provider_path(&packed.data)?,
            for_32_bit,
        });
    }
    providers.sort_by_key(|p| p.for_32_bit);
    Some(providers)
}

/// `PackedCatalogItem` begins with a null-terminated ANSI path padded to `MAX_PATH` (260 bytes).
fn packed_provider_path(hex: &str) -> Option<String> {
    const MAX_PATH: usize = 260;
    let bytes: Vec<u8> = (0..hex.len().min(MAX_PATH * 2) / 2)
        .map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    let end = bytes.iter().position(|&b| b == 0).filter(|&e| e > 0)?;
    Some(decode_output_in(&bytes[..end], CodePage::Ansi))
}

fn as_32_bit_programs_see(path: &str) -> String {
    const SYSTEM32: &str = r"\system32\";
    match path.to_ascii_lowercase().find(SYSTEM32) {
        Some(at) => format!(r"{}\SysWOW64\{}", &path[..at], &path[at + SYSTEM32.len()..]),
        None => path.to_string(),
    }
}

/// Unexpandable env vars return `false` so unverifiable entries are never flagged as corrupt.
pub fn provider_is_missing(provider: &WinsockProvider) -> bool {
    provider_is_missing_where(provider, &|p| !crate::utils::system_info::is_gone(p))
}

pub(super) fn provider_is_missing_where(
    provider: &WinsockProvider,
    exists: &dyn Fn(&Path) -> bool,
) -> bool {
    let Some(mut expanded) = expand_percent_vars(&provider.path, false, |n| std::env::var(n).ok())
    else {
        return false;
    };
    if provider.for_32_bit {
        expanded = as_32_bit_programs_see(&expanded);
    }
    let path = Path::new(&expanded);
    path.is_absolute() && !exists(path)
}
