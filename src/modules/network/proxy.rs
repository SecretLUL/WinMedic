use crate::utils::registry::{self, RegKeyValues};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

pub(super) const WINHTTP_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
pub(super) const INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const PROXY_TYPE_PROXY: u32 = 0x02;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct UserInternetSettings {
    pub(super) proxy_server: Option<String>,
    pub(super) auto_config_url: Option<String>,
}

pub(super) fn parse_user_internet_settings(keys: &[RegKeyValues]) -> UserInternetSettings {
    let val = |name: &str| {
        registry::find(keys, INTERNET_SETTINGS_KEY, name)
            .map(|v| v.data.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let enabled = registry::find(keys, INTERNET_SETTINGS_KEY, "ProxyEnable")
        .and_then(|v| v.number())
        == Some(1);
    UserInternetSettings {
        proxy_server: val("ProxyServer").filter(|_| enabled),
        auto_config_url: val("AutoConfigURL"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinHttpProxy {
    pub server: String,
    pub bypass: Option<String>,
}

impl WinHttpProxy {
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

/// Parses binary `WinHttpSettings` (flags at offset 8); stale strings are ignored when `PROXY_TYPE_PROXY` is clear.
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
    let bypass = text_at(end).map(|(b, _)| b).filter(|b| !b.is_empty());
    Some(WinHttpProxy { server, bypass })
}

fn strip_scheme<'a>(s: &'a str, schemes: &[(&str, u16)]) -> Option<(&'a str, u16)> {
    schemes.iter().find_map(|&(prefix, port)| {
        s.get(..prefix.len())
            .filter(|p| p.eq_ignore_ascii_case(prefix))
            .map(|_| (&s[prefix.len()..], port))
    })
}

pub fn proxy_endpoints(server: &str) -> Vec<String> {
    let mut endpoints = Vec::new();
    for entry in server.split([';', ' ']).filter(|p| !p.is_empty()) {
        let host = entry.split_once('=').map_or(entry, |(_, h)| h);
        let host = strip_scheme(host, &[("http://", 80), ("https://", 80)])
            .map_or(host, |(h, _)| h)
            .trim_end_matches('/');
        if host.is_empty() {
            continue;
        }
        let endpoint = if host.starts_with('[') && !host.ends_with(']')
            || !host.starts_with('[') && host.contains(':')
        {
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

fn endpoint_is_loopback(endpoint: &str) -> bool {
    let host = endpoint.rsplit_once(':').map_or(endpoint, |(h, _)| h);
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub fn proxy_is_on_this_pc(server: &str) -> bool {
    let endpoints = proxy_endpoints(server);
    !endpoints.is_empty() && endpoints.iter().all(|e| endpoint_is_loopback(e))
}

pub fn pac_url_endpoint(url: &str) -> Option<String> {
    let (rest, default_port) = strip_scheme(
        url.trim(),
        &[("http://", 80), ("https://", 443), ("ftp://", 21)],
    )?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let hp = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if hp.is_empty() {
        return None;
    }
    if hp.starts_with('[') {
        let close = hp.find(']')?;
        let (host, after) = (&hp[..=close], &hp[close + 1..]);
        if after.is_empty() {
            Some(format!("{host}:{default_port}"))
        } else {
            let port = after.strip_prefix(':')?;
            (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
                .then(|| format!("{host}:{port}"))
        }
    } else if let Some((host, port)) = hp.rsplit_once(':') {
        (!host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            .then(|| format!("{host}:{port}"))
    } else {
        Some(format!("{hp}:{default_port}"))
    }
}

pub fn pac_url_is_on_this_pc(url: &str) -> bool {
    pac_url_endpoint(url).is_some_and(|e| endpoint_is_loopback(&e))
}

pub type ProxyProbe = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

pub(super) fn real_proxy_probe() -> ProxyProbe {
    Arc::new(|endpoint: &str| {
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
