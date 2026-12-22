//! OS transports receive only fixed text. Network identity stays local to the monitor.

#[cfg(target_os = "macos")]
pub(super) fn show(body: &str) {
    unsafe extern "C" {
        fn ordonnanz_notify(body: *const std::ffi::c_char);
    }
    if let Ok(text) = std::ffi::CString::new(body) {
        // SAFETY: Swift copies this NUL-terminated string before returning.
        unsafe { ordonnanz_notify(text.as_ptr()) };
    }
}

#[cfg(target_os = "macos")]
pub(super) fn network() -> Option<String> {
    let route = ordonnanz_platform::macos::default_route_snapshot().ok()?;
    Some(
        route
            .interface
            .map_or_else(String::new, |name| format!("{name}:{:?}", route.gateway)),
    )
}

#[cfg(target_os = "linux")]
pub(super) fn show(body: &str) {
    use dbus::blocking::Connection;
    if let Ok(bus) = Connection::new_session() {
        let proxy = bus.with_proxy(
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            std::time::Duration::from_secs(2),
        );
        let _: Result<(u32,), _> = proxy.method_call(
            "org.freedesktop.Notifications",
            "Notify",
            (
                "Ordonnanz",
                0u32,
                "",
                "Ordonnanz",
                body,
                Vec::<String>::new(),
                dbus::arg::PropMap::new(),
                -1i32,
            ),
        );
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_default(table: &str) -> String {
    table
        .lines()
        .skip(1)
        .filter_map(|row| {
            let mut fields = row.split_whitespace();
            let interface = fields.next()?;
            let destination = fields.next()?;
            let gateway = fields.next()?;
            let flags = u32::from_str_radix(fields.next()?, 16).ok()?;
            let metric = fields.nth(2)?.parse::<u32>().ok()?;
            let mask = fields.next()?;
            (destination == "00000000"
                && mask == "00000000"
                && flags & 1 != 0
                && flags & 0x200 == 0)
                .then_some((metric, interface, gateway))
        })
        .min()
        .map_or_else(String::new, |(_, interface, gateway)| {
            format!("{interface}:{gateway}")
        })
}

#[cfg(target_os = "linux")]
pub(super) fn network() -> Option<String> {
    std::fs::read_to_string("/proc/net/route")
        .ok()
        .map(|table| linux_default(&table))
}

#[cfg(target_os = "windows")]
pub(super) fn show(body: &str) {
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::core::HSTRING;
    let send = || -> windows::core::Result<()> {
        let xml = XmlDocument::new()?;
        let escaped = body
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        xml.LoadXml(&HSTRING::from(format!("<toast><visual><binding template=\"ToastGeneric\"><text>Ordonnanz</text><text>{escaped}</text></binding></visual></toast>")))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(
            "org.ordonnanz.desktop",
        ))?
        .Show(&toast)
    };
    let _ = send();
}

#[cfg(target_os = "windows")]
pub(super) fn network() -> Option<String> {
    use windows::Networking::Connectivity::NetworkInformation;
    let profile = match NetworkInformation::GetInternetConnectionProfile() {
        Ok(profile) => profile,
        Err(error) if error.code().0 == 0 => return Some(String::new()),
        Err(_) => return None,
    };
    let adapter = profile.NetworkAdapter().ok()?.NetworkAdapterId().ok()?;
    Some(format!(
        "{adapter:?}:{}",
        profile.ProfileName().ok()?.to_string_lossy()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ignores_split_vpn_routes_and_down_interfaces() {
        let table = "headers\ntun0 00000000 0 0001 0 0 1 00000080\neth0 00000000 A 0000 0 0 1 00000000\nwlan0 00000000 B 0003 0 0 10 00000000";
        assert_eq!(linux_default(table), "wlan0:B");
        assert!(linux_default("headers").is_empty());
    }
}
