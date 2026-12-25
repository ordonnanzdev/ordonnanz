//! Local gaming inventory. Retain only known catalogue identifiers between UI refreshes.

use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use ordonnanz_gaming::catalog::identify;

type Running = BTreeSet<&'static str>;
type InventoryCache = Mutex<Option<(Instant, Option<Running>)>>;

/// Wine can expose a runtime path and a separate Windows executable name.
/// Never use partial matches on truncated process names.
pub(crate) fn owner_title(
    path: Option<&str>,
    name: Option<&str>,
) -> Option<&'static ordonnanz_gaming::catalog::Title> {
    if let Some(exe) = path {
        let exe = if cfg!(target_os = "linux") {
            exe.strip_suffix(" (deleted)").unwrap_or(exe)
        } else {
            exe
        };
        if cfg!(any(target_os = "linux", target_os = "macos")) && wrapper(exe) {
            return name
                .filter(|n| !n.contains(['/', '\\']) && n.to_ascii_lowercase().ends_with(".exe"))
                .and_then(identify);
        }
        // Some packaged clients share the Electron executable. Restrict
        // process-name matching to known apps, never game priority.
        if exe
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|file| file.eq_ignore_ascii_case("electron"))
        {
            return name
                .filter(|n| !n.contains(['/', '\\']))
                .and_then(identify)
                .filter(|t| !t.game && t.group != ordonnanz_gaming::catalog::Group::Gaming);
        }
        return identify(exe);
    }
    name.and_then(identify)
}

/// Recognize exact application and helper bundle IDs when the executable is generic.
pub(crate) fn bundle_title(bundle: &str) -> Option<&'static ordonnanz_gaming::catalog::Title> {
    let base = match bundle.rsplit_once('.') {
        Some((base, suffix)) if suffix.eq_ignore_ascii_case("helper") => base,
        _ => bundle,
    };
    if [
        "com.hnc.Discord",
        "com.hnc.DiscordCanary",
        "com.hnc.DiscordPTB",
    ]
    .iter()
    .any(|id| base.eq_ignore_ascii_case(id))
    {
        return identify("discord");
    }
    None
}

/// Match complete browser executable names. Shared web views may belong to any app.
pub(crate) fn browser_owner(command: &str) -> bool {
    let command = command
        .trim()
        .strip_suffix(" (deleted)")
        .unwrap_or(command.trim());
    let file = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let name = file.strip_suffix(".exe").unwrap_or(&file);
    matches!(
        name,
        "chrome"
            | "google chrome"
            | "google chrome helper"
            | "chromium"
            | "chromium helper"
            | "firefox"
            | "firefox-bin"
            | "firefox-esr"
            | "safari"
            | "msedge"
            | "microsoft edge"
            | "microsoft edge helper"
            | "brave"
            | "brave-browser"
            | "brave browser"
            | "brave browser helper"
            | "opera"
            | "opera helper"
            | "vivaldi"
            | "vivaldi helper"
            | "arc"
            | "arc helper"
    )
}

pub(crate) fn wrapper(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("wine" | "wine64" | "wine-preloader" | "wine64-preloader")
    )
}

fn collect(processes: Vec<crate::detected_apps::RunningProcess>) -> Running {
    processes
        .into_iter()
        .filter_map(|process| identify(&process.command).map(|t| t.id))
        .collect()
}

/// Only called on a control request thread, never in the TUN packet loop.
pub(crate) fn running() -> Option<Running> {
    static CACHE: OnceLock<InventoryCache> = OnceLock::new();
    let mut slot = CACHE.get_or_init(Mutex::default).lock().ok()?;
    if let Some((at, names)) = slot.as_ref() {
        if at.elapsed() < Duration::from_secs(5) {
            return names.clone();
        }
    }
    let names = crate::detected_apps::gaming_processes().map(collect);
    *slot = Some((Instant::now(), names.clone()));
    names
}

pub(crate) fn update_domain(host: &str) -> bool {
    ["download.windowsupdate.com", "dl.delivery.mp.microsoft.com"]
        .iter()
        .any(|suffix| {
            host == *suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

#[test]
fn gaming_filter_is_narrow() {
    assert!(update_domain("a.download.windowsupdate.com"));
    assert!(!update_domain("notdownload.windowsupdate.com"));
    assert!(!update_domain("download.windowsupdate.com.example"));
    assert!(!update_domain("login.microsoft.com"));
}

/// Report a literal region label only. An edge hostname cannot prove match location.
pub(crate) fn region_hint(domain: Option<&str>) -> Option<&str> {
    domain?.split('.').find(|label| {
        matches!(
            *label,
            "eu-west-1"
                | "eu-west-2"
                | "eu-west-3"
                | "eu-central-1"
                | "eu-central-2"
                | "eu-north-1"
                | "eu-south-1"
                | "us-east-1"
                | "us-east-2"
                | "us-west-1"
                | "us-west-2"
                | "ca-central-1"
                | "sa-east-1"
                | "me-central-1"
                | "me-south-1"
                | "af-south-1"
                | "ap-northeast-1"
                | "ap-northeast-2"
                | "ap-south-1"
                | "ap-southeast-1"
                | "ap-southeast-2"
                | "westeurope"
                | "northeurope"
                | "eastus"
                | "westus"
                | "eastasia"
                | "southeastasia"
                | "uaenorth"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gaming_browser_requires_a_complete_name() {
        for name in [
            r"C:\Browser\chrome.exe",
            "/usr/lib/firefox/firefox (deleted)",
            "/Applications/Browser/Google Chrome Helper",
            "Safari",
        ] {
            assert!(browser_owner(name));
        }
        for name in [
            "chrome-update.exe",
            "WebKit.Networking",
            "msedgewebview2.exe",
            "steamwebhelper",
            "Discord Helper",
        ] {
            assert!(!browser_owner(name));
        }
    }

    #[test]
    fn gaming_owner_requires_a_complete_executable() {
        for (path, name, expected) in [
            (
                r"C:\Games\GenshinImpact.exe",
                "Launcher.exe",
                Some("genshin"),
            ),
            (
                "/Applications/Steam.app/Contents/MacOS/steam_osx",
                "Steam",
                Some("steam"),
            ),
            ("/usr/bin/electron", "Discord", Some("discord")),
            ("/usr/bin/electron", "StarRail.exe", None),
            ("/usr/bin/browser", "Discord", None),
            ("/games/HoYoPlay.exe", "StarRail.exe", None),
            ("/games/wine64-preloader", "StarRail.exe", Some("hsr")),
            ("/games/wine64", "GenshinImpact.e", None),
            ("/games/wine64", "helper/StarRail.exe", None),
            ("/games/wine", "PGR.exe", Some("pgr")),
            ("/games/wine", "launcher.exe", None),
        ] {
            let found = owner_title(Some(path), Some(name));
            let expected = if cfg!(windows) && wrapper(path) {
                None
            } else {
                expected
            };
            assert_eq!(found.map(|t| t.id), expected, "{path} {name}");
        }
    }

    #[test]
    fn gaming_inventory_only_reports_named_titles_once() {
        let unix = crate::detected_apps::parse_ps_processes(
            "1 0 /Applications/Steam.app/Contents/MacOS/steam_osx\n2 1 steamwebhelper\n3 0 /opt/java\n4 0 /games/cs2",
        );
        assert_eq!(collect(unix), BTreeSet::from(["cs2", "steam"]));
        let windows = crate::detected_apps::parse_windows_processes(
            r#"[{"ProcessId":1,"Name":"Discovery.exe","ExecutablePath":"D:\\THE FINALS\\Discovery.exe"},{"ProcessId":2,"Name":"RainbowSix.exe"},{"ProcessId":3,"Name":"PathOfExileSteam.exe","ExecutablePath":"D:\\Path of Exile 2\\PathOfExileSteam.exe"},{"ProcessId":4,"Name":"Discovery-d.exe","ExecutablePath":"C:\\Program Files (x86)\\Steam\\steamapps\\common\\The Finals\\Discovery\\Binaries\\Win64\\Discovery-d.exe"},{"ProcessId":5,"Name":"Discovery-e.exe"}]"#,
        );
        assert_eq!(
            collect(windows),
            BTreeSet::from(["finals", "siege", "poe2"])
        );
    }
}
