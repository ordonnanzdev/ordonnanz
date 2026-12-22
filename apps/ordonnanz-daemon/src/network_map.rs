//! Live operating-system network map for Routing System.
//!
//! The collector is read-only: it invokes standard OS tools (`ifconfig`, `netstat`,
//! `scutil`, `networksetup` on macOS; `ip` and `/etc/resolv.conf` on Linux; PowerShell
//! NetTCPIP cmdlets on Windows) and never changes routes, DNS or proxy state. Missing
//! tools or permission failures are reported in `notes` instead of fabricating data.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::{
    NetworkAddressView, NetworkDnsView, NetworkInterfaceView, NetworkMapResponse, NetworkProxyView,
    NetworkRouteView,
};
use serde_json::Value;

/// Collect the live network map for the current operating system.
///
/// # Errors
///
/// Returns a message only when the platform itself is unsupported or no collector ran;
/// individual missing tools are recorded in `notes`.
pub(crate) fn collect_network_map() -> Result<NetworkMapResponse, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    #[cfg(target_os = "macos")]
    {
        macos::collect(now)
    }
    #[cfg(target_os = "linux")]
    {
        linux::collect(now)
    }
    #[cfg(target_os = "windows")]
    {
        windows::collect(now)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = now;
        Err("OS network map collection is implemented on macOS, Linux and Windows".to_string())
    }
}

fn command_output(program: &str, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new(program);
    ordonnanz_platform::windows::hide_console_window(&mut command);
    let output = command
        .args(args)
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            format!("{program} exited with {}", output.status)
        } else {
            format!("{program}: {detail}")
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn interface_kind(name: &str, description: Option<&str>) -> String {
    let lower_name = name.to_ascii_lowercase();
    let lower_desc = description.unwrap_or_default().to_ascii_lowercase();
    if lower_name == "lo" || lower_name == "lo0" || lower_name.starts_with("loopback") {
        "loopback"
    } else if lower_name.starts_with("utun")
        || lower_name.starts_with("tun")
        || lower_name.starts_with("wg")
        || lower_name.starts_with("tap")
    {
        "tunnel"
    } else if lower_name.starts_with("wl")
        || lower_name.starts_with("wlan")
        || lower_desc.contains("wi-fi")
        || lower_desc.contains("wifi")
        || lower_desc.contains("airport")
        || lower_desc.contains("wireless")
    {
        "wireless"
    } else if lower_name.starts_with("en")
        || lower_name.starts_with("eth")
        || lower_desc.contains("ethernet")
        || lower_desc.contains("thunderbolt")
        || lower_desc.contains("usb")
    {
        "wired"
    } else if lower_name.starts_with("bridge") || lower_name.starts_with("awdl") {
        "virtual"
    } else {
        "other"
    }
    .to_string()
}

fn is_default_destination(destination: &str) -> bool {
    matches!(
        destination,
        "default" | "0.0.0.0/0" | "::/0" | "0.0.0.0" | "::"
    )
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    pub(super) fn collect(now: i64) -> Result<NetworkMapResponse, String> {
        let mut notes = Vec::new();
        let hostname = match command_output("hostname", &[]) {
            Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
            Ok(_) => {
                notes.push("hostname returned an empty value".to_string());
                "unknown".to_string()
            }
            Err(error) => {
                notes.push(format!("hostname unavailable: {error}"));
                "unknown".to_string()
            }
        };
        let mut interfaces = match command_output("ifconfig", &["-a"]) {
            Ok(text) => parse_ifconfig(&text),
            Err(error) => {
                notes.push(format!("ifconfig unavailable: {error}"));
                Vec::new()
            }
        };
        match command_output("networksetup", &["-listallhardwareports"]) {
            Ok(text) => {
                let ports = parse_hardware_ports(&text);
                for interface in &mut interfaces {
                    if let Some(port) = ports.get(&interface.name) {
                        interface.description = Some(port.clone());
                    }
                    interface.kind =
                        interface_kind(&interface.name, interface.description.as_deref());
                }
            }
            Err(error) => notes.push(format!("networksetup hardware ports unavailable: {error}")),
        }
        let mut routes = Vec::new();
        for (family, flag) in [("ipv4", "inet"), ("ipv6", "inet6")] {
            match command_output("netstat", &["-rn", "-f", flag]) {
                Ok(text) => routes.extend(parse_netstat_routes(&text, family)),
                Err(error) => notes.push(format!("netstat {flag} routes unavailable: {error}")),
            }
        }
        let dns = match command_output("scutil", &["--dns"]) {
            Ok(text) => parse_scutil_dns(&text),
            Err(error) => {
                notes.push(format!("scutil --dns unavailable: {error}"));
                NetworkDnsView::default()
            }
        };
        let proxy = match command_output("scutil", &["--proxy"]) {
            Ok(text) => parse_scutil_proxy(&text),
            Err(error) => {
                notes.push(format!("scutil --proxy unavailable: {error}"));
                NetworkProxyView::default()
            }
        };
        let default_routes = routes
            .iter()
            .filter(|route| is_default_destination(&route.destination))
            .cloned()
            .collect();
        Ok(NetworkMapResponse {
            platform: "macos".to_string(),
            hostname,
            generated_at: now,
            default_routes,
            interfaces,
            routes,
            dns,
            proxy,
            detected_apps: Vec::new(),
            conflicts: Vec::new(),
            orphans: Vec::new(),
            notes,
        })
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_hardware_ports(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut ports = std::collections::BTreeMap::new();
    let mut current_port: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Hardware Port:") {
            current_port = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Device:") {
            if let Some(port) = current_port.take() {
                ports.insert(value.trim().to_string(), port);
            }
        }
    }
    ports
}

#[cfg(any(target_os = "macos", test))]
fn parse_ifconfig(text: &str) -> Vec<NetworkInterfaceView> {
    let mut interfaces: Vec<NetworkInterfaceView> = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with(char::is_whitespace) {
            let Some(interface) = interfaces.last_mut() else {
                continue;
            };
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("ether ") {
                interface.mac_address = rest
                    .split_whitespace()
                    .next()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string);
            } else if let Some(rest) = trimmed.strip_prefix("inet ") {
                let mut parts = rest.split_whitespace();
                if let Some(address) = parts.next() {
                    let mut prefix = None;
                    while let Some(part) = parts.next() {
                        if part == "netmask" {
                            if let Some(mask) = parts.next() {
                                prefix = mask
                                    .strip_prefix("0x")
                                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                                    .map(|value| value.count_ones() as u8);
                            }
                        }
                    }
                    interface.addresses.push(NetworkAddressView {
                        family: "ipv4".to_string(),
                        address: address.to_string(),
                        prefix_len: prefix,
                        scope: None,
                    });
                }
            } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
                let mut parts = rest.split_whitespace();
                let address = parts.next().map(str::to_string);
                let mut prefix = None;
                let mut scope = None;
                while let Some(part) = parts.next() {
                    if part == "prefixlen" {
                        prefix = parts.next().and_then(|value| value.parse::<u8>().ok());
                    } else if part == "scopeid" {
                        let _ = parts.next();
                    } else if part.starts_with("scopeid") {
                        continue;
                    } else if part == "temporary" || part == "secured" {
                        scope.get_or_insert_with(|| part.to_string());
                    }
                }
                if let Some(address) = address {
                    if scope.is_none() && address.to_ascii_lowercase().starts_with("fe80") {
                        scope = Some("link-local".to_string());
                    }
                    interface.addresses.push(NetworkAddressView {
                        family: "ipv6".to_string(),
                        address,
                        prefix_len: prefix,
                        scope,
                    });
                }
            } else if let Some(value) = trimmed.strip_prefix("status:") {
                interface.up = value.trim() == "active";
            }
            continue;
        }
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let flags_up = rest
            .split_once('<')
            .and_then(|(_, tail)| tail.split_once('>'))
            .is_some_and(|(flags, _)| flags.split(',').any(|flag| flag == "UP"));
        let mtu = rest
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|pair| pair[0] == "mtu")
            .and_then(|pair| pair[1].parse::<u32>().ok());
        let name = name.trim().to_string();
        let kind = interface_kind(&name, None);
        interfaces.push(NetworkInterfaceView {
            name,
            description: None,
            kind,
            up: flags_up,
            mac_address: None,
            mtu,
            addresses: Vec::new(),
        });
    }
    interfaces
}

#[cfg(any(target_os = "macos", test))]
fn parse_netstat_routes(text: &str, family: &str) -> Vec<NetworkRouteView> {
    let mut routes = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if matches!(
            fields[0],
            "Routing" | "Internet:" | "Internet6:" | "Destination" | "Proto"
        ) || fields[0].starts_with("Routing")
        {
            continue;
        }
        if !fields[0]
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphanumeric())
        {
            continue;
        }
        let destination = fields[0].to_string();
        let gateway = (fields[1] != "link#0").then(|| fields[1].to_string());
        let flags = fields[2]
            .chars()
            .map(|flag| flag.to_string())
            .collect::<Vec<_>>();
        let interface = Some(fields[3].to_string());
        routes.push(NetworkRouteView {
            family: family.to_string(),
            destination,
            gateway,
            interface,
            metric: None,
            flags,
        });
    }
    routes
}

#[cfg(any(target_os = "macos", test))]
fn parse_scutil_dns(text: &str) -> NetworkDnsView {
    let mut servers = Vec::new();
    let mut search_domains = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((key, value)) = trimmed.split_once(':') {
            if key.trim().starts_with("nameserver[") {
                let server = value.trim().to_string();
                if !server.is_empty() && !servers.contains(&server) {
                    servers.push(server);
                }
            } else if key.trim().starts_with("search domain[") {
                let domain = value.trim().to_string();
                if !domain.is_empty() && !search_domains.contains(&domain) {
                    search_domains.push(domain);
                }
            }
        }
    }
    NetworkDnsView {
        servers,
        search_domains,
        source: "scutil --dns".to_string(),
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_scutil_proxy(text: &str) -> NetworkProxyView {
    let mut values = std::collections::BTreeMap::new();
    let mut bypass = Vec::new();
    let mut in_exceptions = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if in_exceptions {
            if trimmed.contains('}') {
                in_exceptions = false;
                continue;
            }
            if let Some((_, value)) = trimmed.split_once(':') {
                let value = value.trim().trim_matches('"').to_string();
                if !value.is_empty() {
                    bypass.push(value);
                }
            }
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').to_string();
        if key == "ExceptionsList" {
            if value.contains('}') {
                continue;
            }
            in_exceptions = true;
            continue;
        }
        values.insert(key.to_string(), value);
    }
    let enabled = |key: &str| values.get(key).is_some_and(|value| value == "1");
    let proxy = |scheme: &str, enable: &str, host: &str, port: &str| -> Option<String> {
        if !enabled(enable) {
            return None;
        }
        let host = values.get(host).filter(|value| !value.is_empty())?;
        let port = values.get(port).filter(|value| !value.is_empty());
        Some(match port {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        })
    };
    NetworkProxyView {
        http_proxy: proxy("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        https_proxy: proxy("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        socks_proxy: proxy("socks5", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
        auto_config_url: if enabled("ProxyAutoConfigEnable") {
            values.get("ProxyAutoConfigURLString").cloned()
        } else {
            None
        },
        bypass,
        source: "scutil --proxy".to_string(),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    const IP: &str = "ip";

    pub(super) fn collect(now: i64) -> Result<NetworkMapResponse, String> {
        let mut notes = Vec::new();
        let hostname = match command_output("hostname", &[]) {
            Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
            Ok(_) => {
                notes.push("hostname returned an empty value".to_string());
                "unknown".to_string()
            }
            Err(error) => {
                notes.push(format!("hostname unavailable: {error}"));
                "unknown".to_string()
            }
        };
        let interfaces = match command_output(IP, &["-j", "address", "show"]) {
            Ok(text) => match parse_linux_interfaces(&text) {
                Ok(interfaces) => interfaces,
                Err(error) => {
                    notes.push(format!("ip address JSON parse failed: {error}"));
                    Vec::new()
                }
            },
            Err(error) => {
                notes.push(format!("ip -j address show unavailable: {error}"));
                Vec::new()
            }
        };
        let mut routes = Vec::new();
        for (family, flag) in [("ipv4", "-4"), ("ipv6", "-6")] {
            match command_output(IP, &["-j", flag, "route", "show"]) {
                Ok(text) => match parse_linux_routes(&text, family) {
                    Ok(parsed) => routes.extend(parsed),
                    Err(error) => notes.push(format!("ip {flag} route JSON parse failed: {error}")),
                },
                Err(error) => notes.push(format!("ip {flag} route unavailable: {error}")),
            }
        }
        let dns = match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(text) => parse_resolv_conf(&text),
            Err(error) => {
                notes.push(format!("/etc/resolv.conf unavailable: {error}"));
                NetworkDnsView {
                    source: "/etc/resolv.conf".to_string(),
                    ..NetworkDnsView::default()
                }
            }
        };
        let proxy = linux_proxy_from_environment();
        let default_routes = routes
            .iter()
            .filter(|route| is_default_destination(&route.destination))
            .cloned()
            .collect();
        Ok(NetworkMapResponse {
            platform: "linux".to_string(),
            hostname,
            generated_at: now,
            default_routes,
            interfaces,
            routes,
            dns,
            proxy,
            detected_apps: Vec::new(),
            conflicts: Vec::new(),
            orphans: Vec::new(),
            notes,
        })
    }

    fn linux_proxy_from_environment() -> NetworkProxyView {
        let env = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|value| value.trim().to_string())
        };
        NetworkProxyView {
            http_proxy: env("http_proxy").or_else(|| env("HTTP_PROXY")),
            https_proxy: env("https_proxy").or_else(|| env("HTTPS_PROXY")),
            socks_proxy: env("all_proxy").or_else(|| env("ALL_PROXY")),
            auto_config_url: None,
            bypass: env("no_proxy")
                .or_else(|| env("NO_PROXY"))
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|entry| !entry.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            source: "environment (desktop proxies may live in the desktop settings)".to_string(),
        }
    }
}

#[allow(dead_code)]
fn json_array_or_single(text: &str) -> Result<Vec<Value>, String> {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|error| error.to_string())?;
    match value {
        Value::Array(items) => Ok(items),
        Value::Object(object) => Ok(vec![Value::Object(object)]),
        _ => Ok(Vec::new()),
    }
}

#[allow(dead_code)]
fn json_text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

#[allow(dead_code)]
fn json_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

#[allow(dead_code)]
fn parse_linux_interfaces(text: &str) -> Result<Vec<NetworkInterfaceView>, String> {
    let values = json_array_or_single(text)?;
    let mut interfaces = Vec::new();
    for value in values {
        let Some(name) = json_text(&value, "ifname").map(str::to_string) else {
            continue;
        };
        let flags = value
            .get("flags")
            .and_then(Value::as_array)
            .map(|flags| {
                flags
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let operstate = json_text(&value, "operstate").unwrap_or_default();
        let up = operstate.eq_ignore_ascii_case("up")
            || operstate.eq_ignore_ascii_case("unknown") && flags.iter().any(|flag| flag == "UP")
            || flags.iter().any(|flag| flag == "UP");
        let addresses = value
            .get("addr_info")
            .and_then(Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| {
                        let local = json_text(entry, "local")?;
                        let family = match json_text(entry, "family") {
                            Some("inet") => "ipv4",
                            Some("inet6") => "ipv6",
                            _ => return None,
                        };
                        Some(NetworkAddressView {
                            family: family.to_string(),
                            address: local.to_string(),
                            prefix_len: json_u64(entry, "prefixlen").map(|value| value as u8),
                            scope: json_text(entry, "scope").map(str::to_string),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let description = value
            .get("ifalias")
            .and_then(Value::as_str)
            .filter(|alias| !alias.trim().is_empty())
            .map(str::to_string);
        let kind = interface_kind(&name, description.as_deref());
        interfaces.push(NetworkInterfaceView {
            name,
            description,
            kind,
            up,
            mac_address: json_text(&value, "address").map(str::to_string),
            mtu: json_u64(&value, "mtu").map(|value| value as u32),
            addresses,
        });
    }
    Ok(interfaces)
}

#[allow(dead_code)]
fn parse_linux_routes(text: &str, family: &str) -> Result<Vec<NetworkRouteView>, String> {
    let values = json_array_or_single(text)?;
    let mut routes = Vec::new();
    for value in values {
        let Some(destination) = json_text(&value, "dst").map(str::to_string) else {
            continue;
        };
        routes.push(NetworkRouteView {
            family: family.to_string(),
            destination,
            gateway: json_text(&value, "gateway").map(str::to_string),
            interface: json_text(&value, "dev").map(str::to_string),
            metric: json_u64(&value, "metric").map(|value| value as u32),
            flags: json_text(&value, "protocol")
                .map(|protocol| vec![protocol.to_string()])
                .unwrap_or_default(),
        });
    }
    Ok(routes)
}

#[allow(dead_code)]
fn parse_resolv_conf(text: &str) -> NetworkDnsView {
    let mut servers = Vec::new();
    let mut search_domains = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("nameserver") => {
                if let Some(server) = parts.next() {
                    let server = server.to_string();
                    if !servers.contains(&server) {
                        servers.push(server);
                    }
                }
            }
            Some("search") | Some("domain") => {
                for domain in parts {
                    let domain = domain.to_string();
                    if !search_domains.contains(&domain) {
                        search_domains.push(domain);
                    }
                }
            }
            _ => {}
        }
    }
    NetworkDnsView {
        servers,
        search_domains,
        source: "/etc/resolv.conf".to_string(),
    }
}

#[allow(dead_code)]
fn parse_windows_interfaces(
    adapters: &str,
    addresses: &str,
) -> Result<Vec<NetworkInterfaceView>, String> {
    let mut interfaces = Vec::new();
    for adapter in json_array_or_single(adapters)? {
        let Some(name) = json_text(&adapter, "Name").map(str::to_string) else {
            continue;
        };
        let description = json_text(&adapter, "InterfaceDescription")
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string);
        let status = json_text(&adapter, "Status").unwrap_or_default();
        let kind = interface_kind(&name, description.as_deref());
        interfaces.push(NetworkInterfaceView {
            name,
            description,
            kind,
            up: status.eq_ignore_ascii_case("Up"),
            mac_address: json_text(&adapter, "MacAddress").map(str::to_string),
            mtu: json_u64(&adapter, "MtuSize").map(|value| value as u32),
            addresses: Vec::new(),
        });
    }
    for address in json_array_or_single(addresses)? {
        let Some(alias) = json_text(&address, "InterfaceAlias") else {
            continue;
        };
        let Some(interface) = interfaces.iter_mut().find(|entry| entry.name == alias) else {
            continue;
        };
        let Some(ip) = json_text(&address, "IPAddress") else {
            continue;
        };
        let family = if ip.contains(':') { "ipv6" } else { "ipv4" };
        interface.addresses.push(NetworkAddressView {
            family: family.to_string(),
            address: ip.to_string(),
            prefix_len: json_u64(&address, "PrefixLength").map(|value| value as u8),
            scope: None,
        });
    }
    Ok(interfaces)
}

#[allow(dead_code)]
fn parse_windows_routes(text: &str) -> Result<Vec<NetworkRouteView>, String> {
    let mut routes = Vec::new();
    for route in json_array_or_single(text)? {
        let Some(destination) = json_text(&route, "DestinationPrefix").map(str::to_string) else {
            continue;
        };
        let family = if destination.contains(':') {
            "ipv6"
        } else {
            "ipv4"
        };
        let next_hop = json_text(&route, "NextHop")
            .filter(|value| !value.is_empty() && *value != "0.0.0.0" && *value != "::")
            .map(str::to_string);
        routes.push(NetworkRouteView {
            family: family.to_string(),
            destination,
            gateway: next_hop,
            interface: json_text(&route, "InterfaceAlias").map(str::to_string),
            metric: json_u64(&route, "RouteMetric").map(|value| value as u32),
            flags: Vec::new(),
        });
    }
    Ok(routes)
}

#[allow(dead_code)]
fn parse_windows_dns(text: &str) -> Result<NetworkDnsView, String> {
    let mut servers = Vec::new();
    let mut search_domains = Vec::new();
    for entry in json_array_or_single(text)? {
        if let Some(alias) = json_text(&entry, "InterfaceAlias") {
            search_domains.push(alias.to_string());
        }
        match entry.get("ServerAddresses") {
            Some(Value::Array(items)) => {
                for server in items.iter().filter_map(Value::as_str) {
                    if !servers.iter().any(|existing| existing == server) {
                        servers.push(server.to_string());
                    }
                }
            }
            Some(Value::String(server))
                if !server.is_empty() && !servers.iter().any(|existing| existing == server) =>
            {
                servers.push(server.clone());
            }
            _ => {}
        }
    }
    Ok(NetworkDnsView {
        servers,
        search_domains,
        source: "Get-DnsClientServerAddress".to_string(),
    })
}

#[allow(dead_code)]
fn parse_windows_proxy(text: &str) -> Result<NetworkProxyView, String> {
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}').trim())
        .map_err(|error| error.to_string())?;
    let enabled = value.get("ProxyEnable").and_then(Value::as_u64) == Some(1);
    let server = json_text(&value, "ProxyServer").unwrap_or_default();
    let mut http_proxy = None;
    let mut https_proxy = None;
    let mut socks_proxy = None;
    if enabled && !server.is_empty() {
        if server.contains('=') {
            for entry in server.split(';') {
                if let Some((scheme, address)) = entry.split_once('=') {
                    match scheme.trim().to_ascii_lowercase().as_str() {
                        "http" => http_proxy = Some(format!("http://{}", address.trim())),
                        "https" => https_proxy = Some(format!("https://{}", address.trim())),
                        "socks" | "socks5" => {
                            socks_proxy = Some(format!("socks5://{}", address.trim()))
                        }
                        _ => {}
                    }
                }
            }
        } else {
            http_proxy = Some(format!("http://{server}"));
            https_proxy = Some(format!("http://{server}"));
        }
    }
    let bypass = json_text(&value, "ProxyOverride")
        .map(|value| {
            value
                .split(';')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(NetworkProxyView {
        http_proxy,
        https_proxy,
        socks_proxy,
        auto_config_url: json_text(&value, "AutoConfigURL")
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        bypass,
        source: "Internet Settings registry".to_string(),
    })
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;

    fn powershell(script: &str) -> Result<String, String> {
        let prefixed = format!("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; {script}");
        command_output(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &prefixed],
        )
    }

    pub(super) fn collect(now: i64) -> Result<NetworkMapResponse, String> {
        let mut notes = Vec::new();
        let hostname = match powershell("$env:COMPUTERNAME") {
            Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
            _ => {
                notes.push("hostname query failed".to_string());
                "unknown".to_string()
            }
        };
        let adapters = match powershell(
            "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress,MtuSize | ConvertTo-Json -Compress",
        ) {
            Ok(text) => text,
            Err(error) => {
                notes.push(format!("Get-NetAdapter unavailable: {error}"));
                "[]".to_string()
            }
        };
        let addresses = match powershell(
            "Get-NetIPAddress | Select-Object InterfaceAlias,AddressFamily,IPAddress,PrefixLength | ConvertTo-Json -Compress",
        ) {
            Ok(text) => text,
            Err(error) => {
                notes.push(format!("Get-NetIPAddress unavailable: {error}"));
                "[]".to_string()
            }
        };
        let interfaces = match parse_windows_interfaces(&adapters, &addresses) {
            Ok(interfaces) => interfaces,
            Err(error) => {
                notes.push(format!("interface JSON parse failed: {error}"));
                Vec::new()
            }
        };
        let routes = match powershell(
            "Get-NetRoute | Select-Object AddressFamily,DestinationPrefix,NextHop,InterfaceAlias,RouteMetric | ConvertTo-Json -Compress",
        ) {
            Ok(text) => match parse_windows_routes(&text) {
                Ok(routes) => routes,
                Err(error) => {
                    notes.push(format!("route JSON parse failed: {error}"));
                    Vec::new()
                }
            },
            Err(error) => {
                notes.push(format!("Get-NetRoute unavailable: {error}"));
                Vec::new()
            }
        };
        let dns = match powershell(
            "Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json -Compress",
        ) {
            Ok(text) => parse_windows_dns(&text).unwrap_or_else(|_| {
                notes.push("DNS JSON parse failed".to_string());
                NetworkDnsView::default()
            }),
            Err(error) => {
                notes.push(format!("Get-DnsClientServerAddress unavailable: {error}"));
                NetworkDnsView::default()
            }
        };
        let proxy = match powershell(
            "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL,ProxyOverride | ConvertTo-Json -Compress",
        ) {
            Ok(text) => parse_windows_proxy(&text).unwrap_or_else(|_| {
                notes.push("proxy registry parse failed".to_string());
                NetworkProxyView::default()
            }),
            Err(error) => {
                notes.push(format!("proxy registry unavailable: {error}"));
                NetworkProxyView::default()
            }
        };
        let default_routes = routes
            .iter()
            .filter(|route| is_default_destination(&route.destination))
            .cloned()
            .collect();
        Ok(NetworkMapResponse {
            platform: "windows".to_string(),
            hostname,
            generated_at: now,
            default_routes,
            interfaces,
            routes,
            dns,
            proxy,
            detected_apps: Vec::new(),
            conflicts: Vec::new(),
            orphans: Vec::new(),
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ifconfig_interfaces_addresses_and_hardware_ports() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether aa:bb:cc:dd:ee:ff\n\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x4\n\tstatus: active\n";
        let interfaces = parse_ifconfig(text);
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interfaces[0].kind, "loopback");
        assert_eq!(interfaces[0].addresses[0].address, "127.0.0.1");
        assert_eq!(interfaces[0].addresses[0].prefix_len, Some(8));
        assert_eq!(interfaces[1].name, "en0");
        assert_eq!(interfaces[1].mtu, Some(1500));
        assert_eq!(
            interfaces[1].mac_address.as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert!(interfaces[1].up);
        assert_eq!(interfaces[1].addresses.len(), 2);
        assert_eq!(interfaces[1].addresses[1].prefix_len, Some(64));
        let ports = parse_hardware_ports(
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:ff\n\nHardware Port: Ethernet\nDevice: en1\n",
        );
        assert_eq!(ports.get("en0").map(String::as_str), Some("Wi-Fi"));
        assert_eq!(interface_kind("en0", Some("Wi-Fi")), "wireless");
    }

    #[test]
    fn parses_netstat_dns_and_proxy_outputs() {
        let routes = parse_netstat_routes(
            "Routing tables\n\nInternet:\nDestination        Gateway            Flags        Netif Expire\ndefault            192.168.1.1        UGScg          en0\n127.0.0.1          127.0.0.1          UH             lo0\nexample.com        192.168.1.1        UGSc           en0\n",
            "ipv4",
        );
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].destination, "default");
        assert_eq!(routes[0].gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(routes[0].interface.as_deref(), Some("en0"));
        let dns = parse_scutil_dns(
            "resolver #1\n  nameserver[0] : 1.1.1.1\n  nameserver[1] : 1.0.0.1\n  search domain[0] : lan\nresolver #2\n  nameserver[0] : 1.1.1.1\n  search domain[0] : lan\n",
        );
        assert_eq!(dns.servers, vec!["1.1.1.1", "1.0.0.1"]);
        assert_eq!(dns.search_domains, vec!["lan"]);
        let proxy = parse_scutil_proxy(
            "HTTPEnable : 1\nHTTPProxy : 127.0.0.1\nHTTPPort : 2090\nHTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 2090\nSOCKSEnable : 0\nProxyAutoConfigEnable : 0\nExceptionsList : <array> {\n  0 : *.local\n  1 : 169.254/16\n}\n",
        );
        assert_eq!(proxy.http_proxy.as_deref(), Some("http://127.0.0.1:2090"));
        assert_eq!(proxy.https_proxy.as_deref(), Some("https://127.0.0.1:2090"));
        assert!(proxy.socks_proxy.is_none());
        assert_eq!(proxy.bypass, vec!["*.local", "169.254/16"]);
    }

    #[test]
    fn parses_linux_ip_json_and_resolv_conf() {
        let interfaces = parse_linux_interfaces(
            r#"[{"ifname":"lo","operstate":"UNKNOWN","flags":["LOOPBACK","UP"],"mtu":65536,"address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},{"ifname":"wlan0","operstate":"UP","flags":["UP","BROADCAST"],"mtu":1500,"address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global"},{"family":"inet6","local":"fe80::2","prefixlen":64,"scope":"link"}]}]"#,
        )
        .expect("linux interfaces");
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interfaces[1].kind, "wireless");
        assert!(interfaces[1].up);
        assert_eq!(interfaces[1].addresses.len(), 2);
        let routes = parse_linux_routes(
            r#"[{"dst":"default","gateway":"10.0.0.1","dev":"wlan0","metric":600,"protocol":"dhcp"},{"dst":"10.0.0.0/24","dev":"wlan0","protocol":"kernel","scope":"link"}]"#,
            "ipv4",
        )
        .expect("linux routes");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].gateway.as_deref(), Some("10.0.0.1"));
        assert_eq!(routes[0].metric, Some(600));
        let dns = parse_resolv_conf(
            "# comment\nnameserver 9.9.9.9\nnameserver 1.1.1.1\nsearch lan home.example\n",
        );
        assert_eq!(dns.servers, vec!["9.9.9.9", "1.1.1.1"]);
        assert_eq!(dns.search_domains, vec!["lan", "home.example"]);
    }

    #[test]
    fn parses_windows_powershell_json_outputs_and_default_routes() {
        let adapters = r#"{"Name":"Ethernet","InterfaceDescription":"Intel Ethernet","Status":"Up","MacAddress":"AA-BB-CC-DD-EE-FF","MtuSize":1500}"#;
        let addresses = r#"[{"InterfaceAlias":"Ethernet","AddressFamily":"IPv4","IPAddress":"192.168.1.8","PrefixLength":24},{"InterfaceAlias":"Ethernet","AddressFamily":"IPv6","IPAddress":"fe80::3","PrefixLength":64}]"#;
        let interfaces = parse_windows_interfaces(adapters, addresses).expect("windows interfaces");
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].addresses.len(), 2);
        assert_eq!(interfaces[0].kind, "wired");
        let routes = parse_windows_routes(
            r#"[{"AddressFamily":"IPv4","DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceAlias":"Ethernet","RouteMetric":0},{"AddressFamily":"IPv4","DestinationPrefix":"192.168.1.0/24","NextHop":"0.0.0.0","InterfaceAlias":"Ethernet","RouteMetric":256}]"#,
        )
        .expect("windows routes");
        assert!(is_default_destination(&routes[0].destination));
        assert_eq!(routes[0].gateway.as_deref(), Some("192.168.1.1"));
        let dns = parse_windows_dns(
            r#"{"InterfaceAlias":"Ethernet","ServerAddresses":["1.1.1.1","8.8.8.8"]}"#,
        )
        .expect("windows dns");
        assert_eq!(dns.servers, vec!["1.1.1.1", "8.8.8.8"]);
        let proxy = parse_windows_proxy(
            r#"{"ProxyEnable":1,"ProxyServer":"http=127.0.0.1:2090;https=127.0.0.1:2090;socks=127.0.0.1:2090","AutoConfigURL":null,"ProxyOverride":"*.local;<local>"}"#,
        )
        .expect("windows proxy");
        assert_eq!(proxy.http_proxy.as_deref(), Some("http://127.0.0.1:2090"));
        assert_eq!(proxy.https_proxy.as_deref(), Some("https://127.0.0.1:2090"));
        assert_eq!(
            proxy.socks_proxy.as_deref(),
            Some("socks5://127.0.0.1:2090")
        );
        assert_eq!(proxy.bypass, vec!["*.local", "<local>"]);
    }
}
