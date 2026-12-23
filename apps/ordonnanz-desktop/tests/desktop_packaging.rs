//! Static contract tests for desktop bundle packaging across Linux and macOS (UI-61/UI-65).
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn config() -> serde_json::Value {
    let text = std::fs::read_to_string(manifest_dir().join("tauri.conf.json")).expect("conf");
    serde_json::from_str(&text).expect("valid tauri config json")
}

fn parse_desktop_entry(text: &str) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    let mut in_desktop_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        assert!(in_desktop_entry, "key outside [Desktop Entry]: {line}");
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("desktop entry line has no `=`: {line}"));
        assert!(
            entries.insert(key.to_string(), value.to_string()).is_none(),
            "duplicate desktop entry key `{key}`"
        );
    }
    entries
}

#[test]
fn tauri_config_declares_linux_desktop_packages_and_existing_macos_targets() {
    let config = config();
    let targets: Vec<&str> = config["bundle"]["targets"]
        .as_array()
        .expect("targets array")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    for expected in ["app", "dmg", "deb", "rpm", "appimage"] {
        assert!(
            targets.contains(&expected),
            "missing bundle target {expected}"
        );
    }
    let appimage_files = config["bundle"]["linux"]["appimage"]["files"]
        .as_object()
        .expect("AppImage files map");
    for (installed, source) in [
        ("usr/bin/ordonnanz", "../../target/release/ordonnanz"),
        ("usr/bin/ordonnanzd", "../../target/release/ordonnanzd"),
        (
            "usr/bin/ordonnanz-server",
            "../../target/release/ordonnanz-server",
        ),
        (
            "usr/bin/ordonnanz-mcp",
            "../../target/release/ordonnanz-mcp",
        ),
        (
            "usr/libexec/ordonnanz-helper",
            "../../target/release/ordonnanz-helper",
        ),
        (
            "usr/lib/systemd/system/ordonnanz-helper.service",
            "../../packaging/systemd/system/ordonnanz-helper.service",
        ),
        (
            "usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy",
            "../../packaging/polkit/org.ordonnanz.Helper1.policy",
        ),
        (
            "usr/share/metainfo/org.ordonnanz.desktop.metainfo.xml",
            "linux/org.ordonnanz.desktop.metainfo.xml",
        ),
    ] {
        assert_eq!(
            appimage_files
                .get(installed)
                .and_then(|value| value.as_str()),
            Some(source),
            "AppImage must bundle {installed}"
        );
    }
    for shell in ["deb", "rpm"] {
        let section = &config["bundle"]["linux"][shell];
        assert!(
            section["desktopTemplate"]
                .as_str()
                .is_some_and(|path| path == "linux/ordonnanz.desktop.hbs"),
            "{shell} must use the shared Linux desktop template"
        );
        let depends: Vec<&str> = section["depends"]
            .as_array()
            .expect("depends array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        assert!(
            depends
                .iter()
                .any(|dep| dep.to_ascii_lowercase().contains("webkit2gtk")),
            "{shell} must depend on webkit2gtk runtime"
        );
        assert!(
            depends
                .iter()
                .any(|dep| dep.to_ascii_lowercase().contains("gtk")),
            "{shell} must depend on GTK runtime"
        );
        let recommends: Vec<&str> = section["recommends"]
            .as_array()
            .expect("recommends array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        let declared: Vec<String> = depends
            .iter()
            .chain(recommends.iter())
            .map(|dep| dep.to_ascii_lowercase())
            .collect();
        for expected in ["iproute", "nftables"] {
            assert!(
                declared.iter().any(|dep| dep.contains(expected)),
                "{shell} should declare Linux helper runtime `{expected}`"
            );
        }
        assert!(
            declared.iter().any(|dep| dep.contains("polkit")),
            "{shell} should declare polkit for helper authorization"
        );
    }
}

#[test]
fn tauri_hooks_run_from_workspace_root_and_build_shared_desktop_ui() {
    let config = config();
    for key in ["beforeDevCommand", "beforeBuildCommand"] {
        let hook = &config["build"][key];
        assert_eq!(
            hook["cwd"].as_str(),
            Some("../.."),
            "{key} must resolve from the Tauri app directory to the workspace root"
        );
        let script = hook["script"].as_str().expect("hook script");
        assert!(
            script.starts_with("npm --prefix ui/desktop run "),
            "{key} must build the shared desktop UI: {script}"
        );
        if key == "beforeBuildCommand" {
            for crate_name in [
                "ordonnanz-cli",
                "ordonnanz-daemon",
                "ordonnanz-helper",
                "ordonnanz-mcp",
                "ordonnanz-server",
            ] {
                assert!(
                    script.contains(crate_name),
                    "beforeBuildCommand must build bundled core crate {crate_name}"
                );
            }
        }
    }
}

#[test]
fn macos_app_bundle_embeds_core_daemon_and_helper() {
    let config = config();
    let files = config["bundle"]["macOS"]["files"]
        .as_object()
        .expect("macOS files map");
    for (bundled, source) in [
        ("MacOS/ordonnanz", "../../target/release/ordonnanz"),
        ("MacOS/ordonnanzd", "../../target/release/ordonnanzd"),
        (
            "MacOS/ordonnanz-helper",
            "../../target/release/ordonnanz-helper",
        ),
        (
            "MacOS/ordonnanz-server",
            "../../target/release/ordonnanz-server",
        ),
        ("MacOS/ordonnanz-mcp", "../../target/release/ordonnanz-mcp"),
    ] {
        assert_eq!(
            files.get(bundled).and_then(|value| value.as_str()),
            Some(source),
            "macOS app bundle must embed core binary {bundled}"
        );
    }
}

#[test]
fn linux_bundles_include_core_runtime_and_deb_maintainer_scripts() {
    let config = config();
    let deb = &config["bundle"]["linux"]["deb"];
    let files = deb["files"].as_object().expect("deb files map");
    let rpm_files = config["bundle"]["linux"]["rpm"]["files"]
        .as_object()
        .expect("rpm files map");
    assert!(rpm_files.keys().all(|path| path.starts_with('/')));
    for (installed, source) in [
        ("usr/bin/ordonnanz", "../../target/release/ordonnanz"),
        ("usr/bin/ordonnanzd", "../../target/release/ordonnanzd"),
        (
            "usr/bin/ordonnanz-server",
            "../../target/release/ordonnanz-server",
        ),
        (
            "usr/bin/ordonnanz-mcp",
            "../../target/release/ordonnanz-mcp",
        ),
        (
            "usr/libexec/ordonnanz-helper",
            "../../target/release/ordonnanz-helper",
        ),
        (
            "usr/lib/systemd/system/ordonnanz-helper.service",
            "../../packaging/systemd/system/ordonnanz-helper.service",
        ),
        (
            "usr/lib/systemd/user/ordonnanzd.service",
            "../../packaging/systemd/user/ordonnanzd.service",
        ),
        (
            "usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy",
            "../../packaging/polkit/org.ordonnanz.Helper1.policy",
        ),
        (
            "usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules",
            "../../packaging/polkit/50-ordonnanz-helper.rules",
        ),
    ] {
        assert_eq!(
            files.get(installed).and_then(|value| value.as_str()),
            Some(source),
            "desktop deb must bundle core path {installed}"
        );
        assert_eq!(
            rpm_files
                .get(&format!("/{installed}"))
                .and_then(|value| value.as_str()),
            Some(source),
            "desktop rpm must bundle core path /{installed}"
        );
    }
    for (key, expected) in [
        ("postInstallScript", "../../packaging/debian/postinst"),
        ("preRemoveScript", "../../packaging/debian/prerm"),
        ("postRemoveScript", "../../packaging/debian/postrm"),
    ] {
        assert_eq!(
            deb[key].as_str(),
            Some(expected),
            "desktop deb must carry {key}"
        );
    }
    let depends: Vec<&str> = deb["depends"]
        .as_array()
        .expect("depends array")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    for expected in ["libc6 (>= 2.34)", "iproute2", "nftables"] {
        assert!(
            depends.contains(&expected),
            "desktop deb must depend on core runtime {expected}"
        );
    }
}

#[test]
fn linux_appimage_metadata_declares_product_identity_and_license() {
    let metadata =
        std::fs::read_to_string(manifest_dir().join("linux/org.ordonnanz.desktop.metainfo.xml"))
            .expect("AppStream metadata");
    for needle in [
        "type=\"desktop-application\"",
        "<id>org.ordonnanz.desktop</id>",
        "<metadata_license>AGPL-3.0-or-later</metadata_license>",
        "<project_license>AGPL-3.0-or-later</project_license>",
        "<launchable type=\"desktop-id\">ordonnanz.desktop</launchable>",
        "<content_rating type=\"oars-1.1\"/>",
    ] {
        assert!(
            metadata.contains(needle),
            "AppStream metadata lacks {needle}"
        );
    }
    assert!(
        !metadata.to_ascii_lowercase().contains("password")
            && !metadata.to_ascii_lowercase().contains("secret"),
        "AppStream metadata must carry no credentials"
    );
    assert!(metadata.trim_start().starts_with("<?xml"));
    assert!(metadata.trim_end().ends_with("</component>"));
}

#[test]
fn linux_desktop_entry_registers_deep_links_and_launches_the_host_binary() {
    let template = std::fs::read_to_string(manifest_dir().join("linux/ordonnanz.desktop.hbs"))
        .expect("template exists");
    for variable in [
        "{{name}}",
        "{{comment}}",
        "{{exec}}",
        "{{icon}}",
        "{{categories}}",
    ] {
        assert!(template.contains(variable), "template missing {variable}");
    }
    assert!(template.contains("MimeType=x-scheme-handler/ordonnanz;"));
    assert!(template.contains("Terminal=false"));
    assert!(template.contains("StartupWMClass=ordonnanz"));
    assert!(template.contains("StartupNotify=true"));

    let static_entry =
        std::fs::read_to_string(manifest_dir().join("linux/ordonnanz.desktop")).expect("entry");
    let parsed = parse_desktop_entry(&static_entry);
    assert_eq!(parsed["Type"], "Application");
    assert_eq!(parsed["Name"], "ordonnanz");
    assert_eq!(parsed["TryExec"], "ordonnanz-desktop");
    assert_eq!(parsed["Exec"], "ordonnanz-desktop %u");
    assert_eq!(parsed["Icon"], "ordonnanz");
    assert_eq!(parsed["Terminal"], "false");
    assert_eq!(parsed["StartupWMClass"], "ordonnanz");
    assert_eq!(parsed["MimeType"], "x-scheme-handler/ordonnanz;");
    assert!(
        parsed["Categories"]
            .split(';')
            .any(|category| category == "Network"),
        "Linux launcher must use the Network category"
    );
    assert!(
        !static_entry.to_ascii_lowercase().contains("password")
            && !static_entry.to_ascii_lowercase().contains("secret"),
        "desktop entry must carry no credentials"
    );
    let cargo = std::fs::read_to_string(manifest_dir().join("Cargo.toml")).expect("cargo");
    assert!(cargo.contains("name = \"ordonnanz-desktop\""));
}

#[test]
fn polkit_rule_limits_networkmanager_connectivity_toggle_to_the_helper() {
    let rules = std::fs::read_to_string(
        manifest_dir().join("../../packaging/polkit/50-ordonnanz-helper.rules"),
    )
    .expect("polkit rule");
    assert!(rules.contains("org.freedesktop.NetworkManager.enable-disable-connectivity-check"));
    assert!(rules.contains("subject.user == \"ordonnanz-helper\""));
    assert!(rules.contains("polkit.Result.YES"));
}

#[test]
fn polkit_policy_trusts_the_dedicated_helper_user_for_peer_checks() {
    let policy = std::fs::read_to_string(
        manifest_dir().join("../../packaging/polkit/org.ordonnanz.Helper1.policy"),
    )
    .expect("polkit policy");
    assert!(policy.contains(r#"<action id="org.ordonnanz.helper.manage">"#));
    assert!(
        policy.contains(
            r#"<annotate key="org.freedesktop.policykit.owner">unix-user:ordonnanz-helper</annotate>"#
        ),
        "policy must allow the non-root helper user to check peer identities"
    );
}

#[test]
fn linux_bundle_icons_exist_and_are_declared_for_hicolor() {
    let config = config();
    let icons: Vec<String> = config["bundle"]["icon"]
        .as_array()
        .expect("icons")
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    for required in [
        "icons/32x32.png",
        "icons/128x128.png",
        "icons/128x128@2x.png",
        "icons/icon.png",
    ] {
        assert!(
            icons.iter().any(|icon| icon == required),
            "missing icon declaration {required}"
        );
        assert!(
            manifest_dir().join(required).is_file(),
            "declared icon file is missing: {required}"
        );
    }
    assert!(
        Path::new(&manifest_dir().join("linux/ordonnanz.desktop")).is_file(),
        "static package desktop entry must exist"
    );
}

fn workspace_root() -> PathBuf {
    manifest_dir()
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn windows_config() -> serde_json::Value {
    let text = std::fs::read_to_string(manifest_dir().join("tauri.windows.conf.json"))
        .expect("Windows Tauri config");
    serde_json::from_str(&text).expect("valid Windows Tauri config json")
}

#[test]
fn windows_nsis_installer_bundles_all_core_binaries_and_wintun() {
    let config = windows_config();
    let targets: Vec<&str> = config["bundle"]["targets"]
        .as_array()
        .expect("Windows targets")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert_eq!(
        targets,
        vec!["nsis"],
        "Windows builds a per-machine NSIS package"
    );
    let resources = config["bundle"]["resources"]
        .as_object()
        .expect("Windows resources");
    for bundled in [
        "ordonnanz.exe",
        "ordonnanzd.exe",
        "ordonnanz-helper.exe",
        "ordonnanz-server.exe",
        "ordonnanz-mcp.exe",
        "wintun.dll",
        "configure-path.ps1",
        "wintun-LICENSE.txt",
        "LICENSE.txt",
    ] {
        assert!(
            resources
                .values()
                .any(|value| value.as_str() == Some(bundled)),
            "Windows installer must place {bundled} beside the desktop app"
        );
    }
    let nsis = &config["bundle"]["windows"]["nsis"];
    assert_eq!(nsis["installMode"].as_str(), Some("perMachine"));
    assert_eq!(nsis["startMenuFolder"].as_str(), Some("Ordonnanz"));
    assert_eq!(
        nsis["installerHooks"].as_str(),
        Some("./windows/installer-hooks.nsh")
    );
    assert!(
        manifest_dir().join("windows/installer-hooks.nsh").is_file(),
        "Windows installer hooks must exist"
    );
    let before = config["build"]["beforeBuildCommand"]["script"]
        .as_str()
        .expect("Windows beforeBuildCommand");
    for needle in [
        "ordonnanz-cli",
        "ordonnanz-daemon",
        "ordonnanz-helper",
        "ordonnanz-mcp",
        "ordonnanz-server",
        "packaging/windows/stage-wintun.mjs",
    ] {
        assert!(
            before.contains(needle),
            "Windows beforeBuildCommand must build/stage {needle}"
        );
    }
}

#[test]
fn windows_package_manifest_records_payload_licenses_and_wintun_provenance() {
    let root = workspace_root();
    let package: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("packaging/windows/package.json"))
            .expect("Windows package manifest"),
    )
    .expect("valid package json");
    assert_eq!(package["schema"].as_u64(), Some(1));
    assert_eq!(package["platform"].as_str(), Some("windows"));
    assert_eq!(package["installer"].as_str(), Some("nsis"));
    assert_eq!(
        package["deep_link_scheme"].as_str(),
        Some("ordonnanz"),
        "Windows installer must register the ordonnanz:// scheme"
    );
    let names: Vec<&str> = package["payload"]
        .as_array()
        .expect("payload")
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    for required in [
        "ordonnanz-desktop.exe",
        "ordonnanz.exe",
        "ordonnanzd.exe",
        "ordonnanz-helper.exe",
        "ordonnanz-server.exe",
        "ordonnanz-mcp.exe",
        "wintun.dll",
        "configure-path.ps1",
    ] {
        assert!(
            names.contains(&required),
            "Windows payload lacks {required}"
        );
    }
    for license in package["license_files"].as_array().expect("licenses") {
        let source = license["source"].as_str().expect("license source");
        assert!(
            root.join(source).is_file(),
            "bundled license source {source} is missing"
        );
    }

    let wintun: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("packaging/windows/wintun.json"))
            .expect("Wintun manifest"),
    )
    .expect("valid Wintun json");
    assert_eq!(wintun["version"].as_str(), Some("0.14.1"));
    assert_eq!(
        wintun["architectures"]["amd64"]["sha256"].as_str(),
        Some("e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce")
    );
    assert_eq!(
        wintun["architectures"]["arm64"]["sha256"].as_str(),
        Some("f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80")
    );
    let license = std::fs::read_to_string(root.join("packaging/windows/wintun-LICENSE.txt"))
        .expect("Wintun license");
    for needle in [
        "Prebuilt Binaries License",
        "LICENSE GRANT",
        "WireGuard LLC",
    ] {
        assert!(license.contains(needle), "Wintun license lacks {needle}");
    }
    let stager = std::fs::read_to_string(root.join("packaging/windows/stage-wintun.mjs"))
        .expect("Wintun staging script");
    for needle in [
        "packaging/windows/wintun.json",
        "createHash(\"sha256\")",
        "hash mismatch",
        "ORDONNANZ_WINTUN_DLL",
    ] {
        assert!(stager.contains(needle), "Wintun stager lacks {needle}");
    }
}

#[test]
fn windows_installer_registers_only_owned_service_protocol_path_and_shortcuts() {
    let root = workspace_root();
    let installer =
        std::fs::read_to_string(root.join("packaging/windows/installer.nsi")).expect("installer");
    for needle in [
        "RequestExecutionLevel admin",
        "InstallDir \"$PROGRAMFILES64\\Ordonnanz\"",
        "CurrentBuildNumber",
        "IntCmpU $0 17763",
        "IsNativeAMD64",
        "IsNativeARM64",
        "File \"${SOURCE_DIR}\\ordonnanz-desktop.exe\"",
        "File \"${SOURCE_DIR}\\ordonnanz.exe\"",
        "File \"${SOURCE_DIR}\\ordonnanzd.exe\"",
        "File \"${SOURCE_DIR}\\ordonnanz-helper.exe\"",
        "File \"${SOURCE_DIR}\\ordonnanz-server.exe\"",
        "File \"${SOURCE_DIR}\\ordonnanz-mcp.exe\"",
        "File \"${WINTUN_DLL}\"",
        "File \"${PATH_SCRIPT}\"",
        "CreateShortCut \"$SMPROGRAMS\\Ordonnanz\\ordonnanz.lnk\"",
        "WriteRegStr HKLM \"${UNINSTALL_KEY}\" \"DisplayName\" \"${APP_NAME}\"",
        "WriteRegStr HKLM \"${UNINSTALL_KEY}\" \"QuietUninstallString\"",
        "ORDONNANZ_INSTALL_SERVICE",
        "ORDONNANZ_UNINSTALL_SERVICE",
        "ORDONNANZ_REGISTER_SHELL",
        "ORDONNANZ_UNREGISTER_SHELL",
        "ORDONNANZ_REGISTER_PATH",
        "ORDONNANZ_UNREGISTER_PATH",
        "DeleteRegKey HKLM \"${UNINSTALL_KEY}\"",
        "DeleteRegKey HKLM \"${INSTALL_KEY}\"",
    ] {
        assert!(
            installer.contains(needle),
            "Windows installer lacks {needle}"
        );
    }
    assert!(
        !installer.contains("RMDir /r"),
        "Windows uninstaller must not recursively delete the install directory"
    );
    assert!(
        !installer.contains("DeleteRegKey HKLM \"Software\""),
        "Windows uninstaller must not delete shared registry roots"
    );
    assert!(
        !installer.contains("CAST_UNINSTALL_KEY"),
        "Windows installer must not reference a misspelled registry key"
    );
    assert!(
        installer.contains("Windows 10 version 1809 (build 17763) or later"),
        "Windows installer must refuse unsupported Windows versions with plain-language copy"
    );
}

#[test]
fn windows_installer_hooks_use_hidden_lifecycle_commands_and_owned_path_entries() {
    let root = workspace_root();
    let hooks =
        std::fs::read_to_string(root.join("apps/ordonnanz-desktop/windows/installer-hooks.nsh"))
            .expect("installer hooks");
    assert!(
        !hooks.contains("taskkill.exe"),
        "Never kill active tunnels during setup"
    );
    for needle in [
        "install --binary \"$INSTDIR\\ordonnanz-helper.exe\" --wintun-dll \"$INSTDIR\\wintun.dll\" --owner-sid \"$OrdonnanzHelperOwner\"",
        "nsExec::ExecToStack",
        "\"$INSTDIR\\ordonnanz-helper.exe\" repair",
        "\"$INSTDIR\\ordonnanz-helper.exe\" uninstall",
        "URL:ordonnanz Protocol",
        "\"$INSTDIR\\ordonnanz-desktop.exe\" \"%1\"",
        "configure-path.ps1",
        "-WindowStyle Hidden",
        "Get-Process -Name ordonnanzd,ordonnanz-desktop",
        "NSIS_HOOK_PREINSTALL",
        "NSIS_HOOK_POSTINSTALL",
        "NSIS_HOOK_PREUNINSTALL",
        "NSIS_HOOK_POSTUNINSTALL",
    ] {
        assert!(
            hooks.contains(needle),
            "Windows installer hooks lack {needle}"
        );
    }
    assert!(
        !hooks.contains("cmd.exe /c") && !hooks.contains("powershell.exe -Command"),
        "Windows installer must not open visible or inline terminal commands"
    );
    assert!(
        hooks.contains("ReadRegStr $0 HKLM \"Software\\Classes\\ordonnanz\\shell\\open\\command\""),
        "Windows uninstaller must inspect the protocol handler before removing it"
    );

    let path_script = std::fs::read_to_string(root.join("packaging/windows/configure-path.ps1"))
        .expect("PATH script");
    for needle in [
        "ValidateSet('add', 'remove')",
        "Session Manager\\Environment",
        "DoNotExpandEnvironmentNames",
        "RegistryValueKind]::ExpandString",
        "OrdonnanzEnvironmentBroadcast",
    ] {
        assert!(path_script.contains(needle), "PATH script lacks {needle}");
    }
    assert!(
        path_script.contains("Join(';', $entries)"),
        "PATH script must preserve unrelated entries"
    );
    assert!(
        !path_script.to_ascii_lowercase().contains("password")
            && !path_script.to_ascii_lowercase().contains("secret"),
        "PATH script must not carry credentials"
    );
}

#[test]
fn windows_installers_resolve_the_helper_owner_before_stopping_the_previous_install() {
    let root = workspace_root();
    for (path, start) in [
        (
            "packaging/windows/installer.nsi",
            "Section \"ordonnanz\" SecMain",
        ),
        (
            "apps/ordonnanz-desktop/windows/installer-hooks.nsh",
            "!macro NSIS_HOOK_PREINSTALL",
        ),
    ] {
        let script = std::fs::read_to_string(root.join(path)).expect("installer source");
        let (_, entry) = script.split_once(start).expect("install entry point");
        let before_stop = entry
            .split_once("!insertmacro ORDONNANZ_STOP_BEFORE_INSTALL")
            .expect("stop step")
            .0;
        assert!(
            before_stop.contains("!insertmacro ORDONNANZ_RESOLVE_HELPER_OWNER"),
            "{path} must resolve the helper owner before stopping an existing installation"
        );
    }
}

#[test]
fn windows_builds_link_a_static_c_runtime() {
    let root = workspace_root();
    for (path, expected) in [
        (
            ".github/workflows/desktop-release.yml",
            "RUSTFLAGS: -C target-feature=+crt-static",
        ),
        (
            ".github/workflows/prepare.yml",
            "RUSTFLAGS: ${{ runner.os == 'Windows' && '-C target-feature=+crt-static' || '' }}",
        ),
        (
            ".github/workflows/ci.yml",
            "RUSTFLAGS: ${{ runner.os == 'Windows' && '-D warnings -C target-feature=+crt-static' || '-D warnings' }}",
        ),
    ] {
        let workflow = std::fs::read_to_string(root.join(path)).expect("workflow");
        assert!(
            workflow.contains(expected),
            "{path} must build Windows executables without a VC runtime DLL dependency"
        );
    }
}

#[test]
fn windows_packaging_files_contain_no_personal_paths_or_secrets() {
    let root = workspace_root();
    let files = [
        "packaging/windows/package.json",
        "packaging/windows/wintun.json",
        "packaging/windows/installer.nsi",
        "packaging/windows/configure-path.ps1",
        "packaging/windows/stage-wintun.mjs",
        "apps/ordonnanz-desktop/windows/installer-hooks.nsh",
        "apps/ordonnanz-desktop/tauri.windows.conf.json",
    ];
    for relative in files {
        let text = std::fs::read_to_string(root.join(relative)).expect("packaging file");
        for forbidden in [
            "/Users/",
            "C:\\Users\\",
            "-----BEGIN",
            "password=",
            "secret=",
            "ORDONNANZ_WINDOWS_CERT_THUMBPRINT=",
        ] {
            assert!(
                !text.contains(forbidden),
                "{relative} must not contain `{forbidden}`"
            );
        }
    }
}
