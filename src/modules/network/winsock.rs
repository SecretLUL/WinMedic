use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::registry::{self, RegKeyValues};

/// Where Windows keeps the Winsock catalog: a subkey for each entry, under
/// `Catalog_Entries64` for 64-bit programs and under `Catalog_Entries` for
/// 32-bit ones.
///
/// Read with `reg query`, not `netsh winsock show catalog`. netsh loads some
/// twenty helper DLLs before it lists anything. On CI's runner, with nothing
/// of them in memory yet, that took 2.6 seconds, and 17 seconds while DISM
/// analysed the component store next to it, as it does during a scan: past
/// every limit the check gave it, so the catalog was never checked there
/// (#343). `reg query` of the same catalog took a second during DISM.
pub(super) const WINSOCK_CATALOG: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9";

/// A provider DLL the Winsock catalog names, and which catalog names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinsockProvider {
    pub path: String,
    /// From the 32-bit catalog: 32-bit programs load it, and for them
    /// `%SystemRoot%\system32` is `SysWOW64`.
    pub for_32_bit: bool,
}

/// The provider DLLs of the Winsock catalog, 64-bit entries first, from
/// `reg query` of [`WINSOCK_CATALOG`] with its subkeys.
///
/// Each entry's `PackedCatalogItem` starts with the provider's path, in the
/// ANSI code page and padded with zeros to `MAX_PATH` (260 bytes); its
/// `WSAPROTOCOL_INFOW` follows. `reg` prints binary data as hex in every
/// display language.
///
/// `None` when the catalog's key is not in `keys`, or when an entry holds no
/// path that can be read: that is a catalog not checked, not a damaged one.
pub fn winsock_catalog_providers(keys: &[RegKeyValues]) -> Option<Vec<WinsockProvider>> {
    let catalog = registry::expand_hive(WINSOCK_CATALOG);
    if !keys.iter().any(|k| k.key.eq_ignore_ascii_case(&catalog)) {
        return None;
    }
    let catalog_64 = format!("{catalog}\\Catalog_Entries64");
    let catalog_32 = format!("{catalog}\\Catalog_Entries");
    let mut providers = Vec::new();
    for key in keys {
        let Some((parent, _entry)) = key.key.rsplit_once('\\') else {
            continue;
        };
        let for_32_bit = if parent.eq_ignore_ascii_case(&catalog_64) {
            false
        } else if parent.eq_ignore_ascii_case(&catalog_32) {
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

/// The provider path at the start of a `PackedCatalogItem` as `reg` prints
/// it, in hex; `None` when no path ends within its 260 bytes.
fn packed_provider_path(hex: &str) -> Option<String> {
    const MAX_PATH: usize = 260;
    let bytes: Vec<u8> = (0..hex.len().min(MAX_PATH * 2) / 2)
        .map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    let end = bytes.iter().position(|&b| b == 0).filter(|&end| end > 0)?;
    Some(decode_output_in(&bytes[..end], CodePage::Ansi))
}

/// `...\system32\x.dll` as a 32-bit program gets it: `...\SysWOW64\x.dll`.
fn as_32_bit_programs_see(path: &str) -> String {
    const SYSTEM32: &str = r"\system32\";
    match path.to_ascii_lowercase().find(SYSTEM32) {
        Some(at) => format!(r"{}\SysWOW64\{}", &path[..at], &path[at + SYSTEM32.len()..]),
        None => path.to_string(),
    }
}

/// Whether a provider path names a file that is not there.
///
/// This is the corruption that breaks networking: an LSP left in the catalog
/// by software that has since been removed. A path with an environment
/// variable this process cannot expand is not judged — an unverifiable entry
/// is not evidence of a broken one.
///
/// A 32-bit entry was looked for where this 64-bit process sees
/// `system32`. A provider that ships only a 32-bit DLL, in `SysWOW64`, was
/// "does not exist", and the reset offered for it removes a working
/// component.
pub fn provider_is_missing(provider: &WinsockProvider) -> bool {
    provider_is_missing_where(provider, &|path| !crate::utils::system_info::is_gone(path))
}

pub(super) fn provider_is_missing_where(
    provider: &WinsockProvider,
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> bool {
    match expand_env_vars(&provider.path) {
        Some(expanded) => {
            let expanded = if provider.for_32_bit {
                as_32_bit_programs_see(&expanded)
            } else {
                expanded
            };
            let expanded = std::path::Path::new(&expanded);
            expanded.is_absolute() && !exists(expanded)
        }
        None => false,
    }
}

/// `%SystemRoot%\x` → `C:\WINDOWS\x`; `None` when a variable is not set.
fn expand_env_vars(path: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        out.push_str(&std::env::var(&after[..end]).ok()?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}
