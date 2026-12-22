//! Build script that embeds the Tauri configuration and ACL capabilities and, on macOS,
//! compiles the native Network Extension lifecycle bridge, the WidgetKit reload host bridge
//! and the WidgetKit widget/control extension into a static Swift library and appex.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    tauri_build::build();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build_network_extension_bridge();
        build_network_extension_provider();
        build_surface_bridge();
        build_widget_extension();
    }
}

fn build_network_extension_bridge() {
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read OUT_DIR: {error}"),
    };
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read CARGO_MANIFEST_DIR: {error}"),
    };
    let sources = [
        "macos/DockVisibility.swift",
        "macos/NetworkExtension/TunnelManager.swift",
        "macos/NetworkExtension/NetworkExtensionIPC.swift",
        "macos/NetworkExtension/NetworkExtensionBridge.swift",
        "macos/NetworkExtension/SystemExtensionManager.swift",
    ];
    for source in sources {
        println!("cargo:rerun-if-changed={source}");
    }
    let library = out_dir.join("libordonnanz_ne.a");
    let target = format!("{}-apple-macos12.0", host_arch());
    let sdk = sdk_path();
    let status = match Command::new("swiftc")
        .current_dir(&manifest_dir)
        .arg("-emit-library")
        .arg("-static")
        .args(["-target", &target, "-sdk", &sdk])
        .args(sources)
        .arg("-o")
        .arg(&library)
        .args([
            "-framework",
            "AppKit",
            "-framework",
            "NetworkExtension",
            "-framework",
            "Network",
            "-framework",
            "SystemExtensions",
            "-framework",
            "Security",
            "-framework",
            "UniformTypeIdentifiers",
        ])
        .status()
    {
        Ok(status) => status,
        Err(error) => {
            panic!("failed to run swiftc for the macOS Network Extension bridge: {error}")
        }
    };
    if !status.success() {
        panic!("swiftc failed to build the macOS Network Extension bridge");
    }
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=ordonnanz_ne");
    for framework in [
        "AppKit",
        "NetworkExtension",
        "Network",
        "Foundation",
        "SystemExtensions",
        "Security",
        "UniformTypeIdentifiers",
    ] {
        println!("cargo:rustc-link-arg=-framework");
        println!("cargo:rustc-link-arg={framework}");
    }
}

fn host_arch() -> &'static str {
    match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported macOS target architecture for Swift builds: {other:?}"),
    }
}

fn command_stdout(command: &mut Command, context: &str) -> String {
    match command.output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        Ok(output) => panic!(
            "{context} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(error) => panic!("{context} failed to start: {error}"),
    }
}

fn sdk_path() -> String {
    command_stdout(
        Command::new("xcrun").args(["--sdk", "macosx", "--show-sdk-path"]),
        "xcrun --show-sdk-path",
    )
}

fn swiftc_path() -> String {
    match command_stdout(
        Command::new("xcrun").args(["--find", "swiftc"]),
        "xcrun --find swiftc",
    ) {
        path if path.is_empty() => "swiftc".to_string(),
        path => path,
    }
}

fn build_surface_bridge() {
    let out_dir = match env::var("OUT_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read OUT_DIR: {error}"),
    };
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read CARGO_MANIFEST_DIR: {error}"),
    };
    let source = manifest_dir.join("macos/Surfaces/SurfaceBridge.swift");
    println!("cargo:rerun-if-changed={}", source.display());
    let target = format!("{}-apple-macos12.0", host_arch());
    let sdk = sdk_path();
    let swiftc = swiftc_path();
    let library = out_dir.join("libordonnanz_surfaces.a");
    let status = match Command::new(&swiftc)
        .args(["-emit-library", "-static", "-target", &target, "-sdk", &sdk])
        .arg(&source)
        .arg("-o")
        .arg(&library)
        .args(["-framework", "WidgetKit"])
        .status()
    {
        Ok(status) => status,
        Err(error) => panic!("failed to run swiftc for the macOS surface bridge: {error}"),
    };
    if !status.success() {
        panic!("swiftc failed to build the macOS surface bridge");
    }
    let toolchain = Path::new(&swiftc)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| {
            PathBuf::from(
                "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain",
            )
        });
    let swift_lib_dir = toolchain.join("usr/lib/swift/macosx");
    let sdk_swift_lib_dir = Path::new(&sdk).join("usr/lib/swift");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-search=native={}", swift_lib_dir.display());
    println!(
        "cargo:rustc-link-search=native={}",
        sdk_swift_lib_dir.display()
    );
    println!("cargo:rustc-link-lib=static=ordonnanz_surfaces");
    println!("cargo:rustc-link-lib=framework=UserNotifications");
    for compatibility_library in ["libswiftCompatibility56.a", "libswiftCompatibilityPacks.a"] {
        let path = swift_lib_dir.join(compatibility_library);
        if path.is_file() {
            println!("cargo:rustc-link-arg=-force_load");
            println!("cargo:rustc-link-arg={}", path.display());
        }
    }
    println!("cargo:rustc-link-arg=-lswiftCore");
    println!("cargo:rustc-link-arg=-rpath");
    println!("cargo:rustc-link-arg=/usr/lib/swift");
    println!("cargo:rustc-link-arg=-framework");
    println!("cargo:rustc-link-arg=WidgetKit");
}

fn run_swiftc_status(label: &str, command: &mut Command) {
    let status = match command.status() {
        Ok(status) => status,
        Err(error) => panic!("failed to run {label}: {error}"),
    };
    if !status.success() {
        panic!("{label} failed");
    }
}

// A metadata file can exist even if extraction missed an individual App Intent.
fn verify_widget_actions(metadata: &Path) {
    for action in [
        "ConnectConnectionIntent",
        "DisconnectConnectionIntent",
        "ToggleConnectionIntent",
        "SelectProfileIntent",
        "RefreshStatusIntent",
        "BrowseGroupIntent",
        "SetConnectionIntent",
    ] {
        let identifier = command_stdout(
            Command::new("/usr/bin/plutil")
                .args([
                    "-extract",
                    &format!("actions.{action}.identifier"),
                    "raw",
                    "-o",
                    "-",
                ])
                .arg(metadata),
            &format!("extracting WidgetKit action {action}"),
        );
        assert!(identifier == action, "unexpected identifier for {action}");
    }
}

fn build_widget_extension() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read CARGO_MANIFEST_DIR: {error}"),
    };
    let widget_dir = manifest_dir.join("macos/Widgets");
    let sources_dir = widget_dir.join("Sources");
    let shared_sources_dir = manifest_dir.join("macos/Shared/Sources");
    let info_plist = widget_dir.join("Info.plist");
    let entitlements = widget_dir.join("OrdonnanzWidgets.entitlements");
    let protocols = widget_dir.join("appintents-protocols.json");
    println!("cargo:rerun-if-changed={}", widget_dir.display());
    println!("cargo:rerun-if-changed={}", sources_dir.display());
    println!("cargo:rerun-if-changed={}", shared_sources_dir.display());
    println!("cargo:rerun-if-changed={}", info_plist.display());
    println!("cargo:rerun-if-changed={}", entitlements.display());
    println!("cargo:rerun-if-changed={}", protocols.display());

    let metadata_tool = match Command::new("xcrun")
        .args(["--find", "appintentsmetadataprocessor"])
        .output()
    {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }
        _ => {
            println!(
                "cargo:warning=appintentsmetadataprocessor is unavailable (full Xcode required); skipping OrdonnanzWidgets.appex build"
            );
            return;
        }
    };
    if metadata_tool.is_empty() {
        println!(
            "cargo:warning=appintentsmetadataprocessor path is empty; skipping OrdonnanzWidgets.appex build"
        );
        return;
    }
    let xcode_build = match Command::new("xcodebuild").args(["-version"]).output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        _ => {
            println!(
                "cargo:warning=xcodebuild is unavailable; skipping OrdonnanzWidgets.appex build"
            );
            return;
        }
    };
    let xcode_version = match xcode_build
        .lines()
        .find(|line| line.starts_with("Build version "))
        .and_then(|line| line.split_whitespace().nth(2))
    {
        Some(version) => version.to_string(),
        None => "0".to_string(),
    };

    let mut sources: Vec<PathBuf> = Vec::new();
    for directory in [&shared_sources_dir, &sources_dir] {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) => panic!("cannot read Swift sources {}: {error}", directory.display()),
        };
        sources.extend(
            entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("swift")),
        );
    }
    sources.sort();
    if sources.is_empty() {
        panic!("no Swift sources found");
    }
    for source in &sources {
        println!("cargo:rerun-if-changed={}", source.display());
    }
    let workspace_icon = manifest_dir.join("icons/icon.png");
    println!("cargo:rerun-if-changed={}", workspace_icon.display());

    let build_dir = widget_dir.join(".build");
    let appex = build_dir.join("OrdonnanzWidgets.appex");
    let object_dir = build_dir.join("obj");
    if let Err(error) = fs::remove_dir_all(&build_dir) {
        if error.kind() != std::io::ErrorKind::NotFound {
            panic!("cannot clean WidgetKit build output: {error}");
        }
    }
    for directory in [
        object_dir.clone(),
        appex.join("Contents/MacOS"),
        appex.join("Contents/Resources"),
    ] {
        if let Err(error) = fs::create_dir_all(&directory) {
            panic!("cannot create {}: {error}", directory.display());
        }
    }

    let target = format!("{}-apple-macos14.0", host_arch());
    let sdk = sdk_path();
    let swiftc = swiftc_path();
    let object = object_dir.join("OrdonnanzWidgets.o");
    let mut compile = Command::new(&swiftc);
    compile
        .args([
            "-parse-as-library",
            "-application-extension",
            "-whole-module-optimization",
            "-target",
            &target,
            "-sdk",
            &sdk,
            "-module-name",
            "OrdonnanzWidgets",
            "-emit-const-values",
            "-Xfrontend",
            "-const-gather-protocols-file",
            "-Xfrontend",
        ])
        .arg(&protocols)
        .arg("-c")
        .args(&sources)
        .arg("-o")
        .arg(&object);
    run_swiftc_status("swiftc WidgetKit compilation", &mut compile);

    let executable = appex.join("Contents/MacOS/OrdonnanzWidgets");
    let mut link = Command::new(&swiftc);
    link.args([
        "-parse-as-library",
        "-application-extension",
        "-target",
        &target,
        "-sdk",
        &sdk,
        "-module-name",
        "OrdonnanzWidgets",
        "-Xlinker",
        "-e",
        "-Xlinker",
        "_NSExtensionMain",
        "-framework",
        "WidgetKit",
        "-framework",
        "SwiftUI",
        "-framework",
        "AppIntents",
        "-framework",
        "AppKit",
    ])
    .arg(&object)
    .arg("-o")
    .arg(&executable);
    run_swiftc_status("swiftc WidgetKit link", &mut link);

    let sources_list = object_dir.join("Sources.txt");
    let const_values_list = object_dir.join("SwiftConstValues.txt");
    let mut source_text = String::new();
    for source in &sources {
        source_text.push_str(&format!("{}\n", source.display()));
    }
    if let Err(error) = fs::write(&sources_list, source_text) {
        panic!("cannot write WidgetKit source list: {error}");
    }
    let const_values = object_dir.join("OrdonnanzWidgets.swiftconstvalues");
    if let Err(error) = fs::write(&const_values_list, format!("{}\n", const_values.display())) {
        panic!("cannot write WidgetKit const values list: {error}");
    }
    if let Err(error) = fs::copy(&info_plist, appex.join("Contents/Info.plist")) {
        panic!("cannot copy WidgetKit Info.plist: {error}");
    }
    if let Err(error) = fs::copy(
        &workspace_icon,
        appex.join("Contents/Resources/workspace-icon.png"),
    ) {
        panic!("cannot copy workspace icon into WidgetKit resources: {error}");
    }

    let toolchain = Path::new(&swiftc)
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|| {
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain"
                .to_string()
        });
    let metadata_status = Command::new(&metadata_tool)
        .arg("--toolchain-dir")
        .arg(&toolchain)
        .args(["--module-name", "OrdonnanzWidgets", "--sdk-root", &sdk])
        .args(["--xcode-version", &xcode_version])
        .args(["--platform-family", "macOS", "--deployment-target", "14.0"])
        .args(["--bundle-identifier", "org.ordonnanz.desktop.widgets"])
        .arg("--output")
        .arg(appex.join("Contents/Resources"))
        .args(["--target-triple", &target])
        .arg("--binary-file")
        .arg(&executable)
        .arg("--source-file-list")
        .arg(&sources_list)
        .arg("--swift-const-vals-list")
        .arg(&const_values_list)
        .args([
            "--deployment-aware-processing",
            "--no-app-shortcuts-localization",
        ])
        .status();
    match metadata_status {
        Ok(status) if status.success() => {}
        Ok(status) => panic!("appintentsmetadataprocessor failed with {status}"),
        Err(error) => panic!("failed to run appintentsmetadataprocessor: {error}"),
    }
    verify_widget_actions(
        &appex.join("Contents/Resources/Metadata.appintents/extract.actionsdata"),
    );

    let identity = env::var("ORDONNANZ_WIDGET_SIGN_IDENTITY")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            env::var("APPLE_SIGNING_IDENTITY")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "-".to_string());
    let mut sign = Command::new("codesign");
    sign.args(["--force", "--sign", &identity, "--entitlements"])
        .arg(&entitlements);
    if identity != "-" {
        sign.args(["--options", "runtime", "--timestamp"]);
    }
    sign.arg(&appex);
    match sign.status() {
        Ok(status) if status.success() => {}
        Ok(status) => panic!("codesign failed for OrdonnanzWidgets.appex with {status}"),
        Err(error) => panic!("failed to run codesign for OrdonnanzWidgets.appex: {error}"),
    }
}

fn build_network_extension_provider() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read CARGO_MANIFEST_DIR: {error}"),
    };
    let extension_dir = manifest_dir.join("macos/NetworkExtension");
    let sources = [
        extension_dir.join("PacketTunnelProvider.swift"),
        extension_dir.join("PacketTunnelXPC.swift"),
        extension_dir.join("NetworkExtensionIPC.swift"),
        extension_dir.join("main.swift"),
    ];
    let info_plist = extension_dir.join("Info.plist");
    let entitlements = extension_dir.join("PacketTunnelProvider.entitlements");
    println!("cargo:rerun-if-changed={}", extension_dir.display());
    for path in [&info_plist, &entitlements] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    for source in &sources {
        println!("cargo:rerun-if-changed={}", source.display());
    }
    let build_dir = extension_dir.join(".build");
    let bundle = build_dir.join("OrdonnanzPacketTunnel.systemextension");
    if let Err(error) = fs::remove_dir_all(&build_dir) {
        if error.kind() != std::io::ErrorKind::NotFound {
            panic!("cannot clean system extension build output: {error}");
        }
    }
    let contents = bundle.join("Contents");
    let macos_dir = contents.join("MacOS");
    if let Err(error) = fs::create_dir_all(&macos_dir) {
        panic!("cannot create system extension bundle: {error}");
    }
    let target = format!("{}-apple-macos12.0", host_arch());
    let sdk = sdk_path();
    let swiftc = swiftc_path();
    let executable = macos_dir.join("OrdonnanzPacketTunnel");
    let mut compile = Command::new(&swiftc);
    compile
        .args([
            "-application-extension",
            "-O",
            "-target",
            &target,
            "-sdk",
            &sdk,
            "-module-name",
            "OrdonnanzPacketTunnel",
            "-framework",
            "NetworkExtension",
            "-framework",
            "Network",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
        ])
        .args(&sources)
        .arg("-o")
        .arg(&executable);
    run_swiftc_status("swiftc Network Extension system extension", &mut compile);

    let plist = match fs::read_to_string(&info_plist) {
        Ok(value) => value,
        Err(error) => panic!("cannot read Network Extension Info.plist: {error}"),
    };
    if let Err(error) = fs::write(contents.join("Info.plist"), plist) {
        panic!("cannot write system extension Info.plist: {error}");
    }
    let sign_status = Command::new("codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--timestamp=none",
            "--entitlements",
        ])
        .arg(&entitlements)
        .arg(&bundle)
        .status();
    match sign_status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            panic!("codesign failed for OrdonnanzPacketTunnel.systemextension with {status}")
        }
        Err(error) => panic!("failed to run codesign for system extension: {error}"),
    }
}
