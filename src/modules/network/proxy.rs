use std::sync::Arc;
use std::time::Duration;

pub(super) const WINHTTP_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

/// Where the user's own proxy is set: `ProxyEnable`, `ProxyServer`, and `AutoConfigURL`.
pub(super) const INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Manual proxy and PAC script (`AutoConfigURL`) read from
/// [`INTERNET_SETTINGS_KEY`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct UserInternetSettings {
    /// Manual `ProxyServer` when `ProxyEnable == 1`.
    pub(super) proxy_server: Option<String>,
    /// Non-empty `AutoConfigURL` (independent of `ProxyEnable`).
    pub(super) auto_config_url: Option<String>,
}

/// Extract manual proxy and PAC script settings from a `reg query` of
/// [`INTERNET_SETTINGS_KEY`].
pub(super) fn parse_user_internet_settings(
    keys: &[crate::utils::registry::RegKeyValues],
) -> UserInternetSettings {
    let enabled = crate::utils::registry::find(keys, INTERNET_SETTINGS_KEY, "ProxyEnable")
        .and_then(|v| v.number())
        == Some(1);
    let proxy_server = crate::utils::registry::find(keys, INTERNET_SETTINGS_KEY, "ProxyServer")
        .map(|v| v.data.trim().to_string())
        .filter(|s| !s.is_empty())
        .filter(|_| enabled);
    let auto_config_url =
        crate::utils::registry::find(keys, INTERNET_SETTINGS_KEY, "AutoConfigURL")
            .map(|v| v.data.trim().to_string())
            .filter(|s| !s.is_empty());
    UserInternetSettings {
        proxy_server,
        auto_config_url,
    }
}

/// `PROXY_TYPE_PROXY` flag in the `WinHttpSettings` access-type DWORD (offset 8..12).
const PROXY_TYPE_PROXY: u32 = 0x02;

/// The proxy WinHTTP is set to, as `netsh winhttp set proxy` stored it.
///
/// WinHTTP is what Windows Update, BITS, the Store and most services connect
/// through, and it keeps its own proxy apart from the browser's - so a
/// leftover proxy here breaks updates while every browser works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinHttpProxy {
    /// `proxy:8080`, or a list such as `http=proxy:8080;https=secure:8443`.
    pub server: String,
    pub bypass: Option<String>,
}

impl WinHttpProxy {
    /// The command that sets this proxy again.
    pub fn restore_command(&self) -> String {
        match &self.bypass {
            Some(bypass) => format!(
                "netsh winhttp set proxy proxy-server=\"{}\" bypass-list=\"{bypass}\"",
                self.server
            ),
            None => format!("netsh winhttp set proxy proxy-server=\"{}\"", self.server),
        }
    }
}

/// The proxy in the `WinHttpSettings` value as `reg` prints it, or `None` for
/// a direct connection.
///
/// The value is a structure of little-endian DWORDs: size, a counter, the
/// access type flags (`0x02` = `PROXY_TYPE_PROXY`), then the proxy's length and
/// name, then the bypass list's length and text. `netsh winhttp show proxy`
/// prints the same, in the display language.
///
/// When `PROXY_TYPE_PROXY` is cleared (e.g. `0x01` direct connection), any
/// string left behind at offset 12 is stale and ignored.
pub fn winhttp_proxy(hex: &str) -> Option<WinHttpProxy> {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect();
    let flags = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?);
    if (flags & PROXY_TYPE_PROXY) == 0 {
        return None;
    }
    let text_at = |offset: usize| -> Option<(String, usize)> {
        let len = u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as usize;
        let text = String::from_utf8_lossy(bytes.get(offset + 4..offset + 4 + len)?)
            .trim()
            .to_string();
        Some((text, offset + 4 + len))
    };
    let (server, end) = text_at(12)?;
    if server.is_empty() {
        return None;
    }
    let bypass = text_at(end)
        .map(|(bypass, _)| bypass)
        .filter(|b| !b.is_empty());
    Some(WinHttpProxy { server, bypass })
}

fn strip_http_scheme(host: &str) -> &str {
    if host
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &host[7..]
    } else if host
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &host[8..]
    } else {
        host
    }
}

/// Every `host:port` a WinHTTP proxy list names, without repeats.
pub fn proxy_endpoints(server: &str) -> Vec<String> {
    let mut endpoints: Vec<String> = Vec::new();
    for entry in server.split([';', ' ']).filter(|p| !p.is_empty()) {
        let host = entry.split_once('=').map_or(entry, |(_, host)| host);
        let host = strip_http_scheme(host).trim_end_matches('/');
        if host.is_empty() {
            continue;
        }
        let endpoint = if host.starts_with('[') {
            if host.ends_with(']') {
                format!("{host}:80")
            } else {
                host.to_string()
            }
        } else if host.contains(':') {
            host.to_string()
        } else {
            format!("{host}:80")
        };
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    endpoints
}

/// Whether a single `host:port` endpoint points at this PC (`localhost`,
/// `127.0.0.0/8`, or `[::1]`).
fn endpoint_is_loopback(endpoint: &str) -> bool {
    let host = endpoint.rsplit_once(':').map_or(endpoint, |(host, _)| host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Whether every endpoint of a proxy list is on this PC (`127.0.0.1`,
/// `localhost`, `[::1]`): such a proxy answers or not whatever the network
/// does.
pub fn proxy_is_on_this_pc(server: &str) -> bool {
    let endpoints = proxy_endpoints(server);
    !endpoints.is_empty() && endpoints.iter().all(|e| endpoint_is_loopback(e))
}

/// Extract the `host:port` TCP endpoint from a PAC `AutoConfigURL`, or `None`
/// for non-network schemes (such as `file://`) or unparseable URLs.
pub fn pac_url_endpoint(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (rest, default_port) = if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        (&trimmed[7..], 80u16)
    } else if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        (&trimmed[8..], 443u16)
    } else if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("ftp://"))
    {
        (&trimmed[6..], 21u16)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        let host = &host_port[..=close];
        let after = &host_port[close + 1..];
        if after.is_empty() {
            Some(format!("{host}:{default_port}"))
        } else if let Some(port) = after.strip_prefix(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                Some(format!("{host}:{port}"))
            } else {
                None
            }
        } else {
            None
        }
    } else if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(format!("{host}:{port}"))
    } else {
        Some(format!("{host_port}:{default_port}"))
    }
}

/// Whether a PAC `AutoConfigURL` points at this PC (`127.0.0.1`, `localhost`,
/// `[::1]`): such a script server answers or not whatever the network does.
pub fn pac_url_is_on_this_pc(url: &str) -> bool {
    pac_url_endpoint(url).is_some_and(|endpoint| endpoint_is_loopback(&endpoint))
}

/// Whether something accepts a TCP connection at `host:port`, and if not,
/// why not.
pub type ProxyProbe = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

pub(super) fn real_proxy_probe() -> ProxyProbe {
    Arc::new(|endpoint: &str| {
        use std::net::{TcpStream, ToSocketAddrs};
        let addrs: Vec<_> = endpoint
            .to_socket_addrs()
            .map_err(|e| format!("cannot be resolved ({e})"))?
            .take(3)
            .collect();
        let mut last = "resolves to no address".to_string();
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                Ok(_) => return Ok(()),
                Err(e) => last = format!("{addr}: {e}"),
            }
        }
        Err(last)
    })
}
