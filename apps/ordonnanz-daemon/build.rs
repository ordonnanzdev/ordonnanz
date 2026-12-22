//! Build script that compiles the macOS Network Extension XPC client shim for ordonnanzd.
//! Other targets build without Swift or XPC dependencies.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=macos/NeXpc.swift");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out_dir = match env::var("OUT_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read OUT_DIR: {error}"),
    };
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(error) => panic!("cannot read CARGO_MANIFEST_DIR: {error}"),
    };
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported macOS target architecture for Swift builds: {other:?}"),
    };
    let sdk = command_stdout(
        Command::new("xcrun").args(["--sdk", "macosx", "--show-sdk-path"]),
        "xcrun --show-sdk-path",
    );
    let swiftc = match command_stdout(
        Command::new("xcrun").args(["--find", "swiftc"]),
        "xcrun --find swiftc",
    ) {
        path if path.is_empty() => "swiftc".to_string(),
        path => path,
    };
    let target = format!("{arch}-apple-macos12.0");
    let library = out_dir.join("libordonnanz_ne_xpc.a");
    let status = Command::new(&swiftc)
        .args([
            "-emit-library",
            "-static",
            "-O",
            "-target",
            &target,
            "-sdk",
            &sdk,
            manifest_dir
                .join("macos/NeXpc.swift")
                .to_string_lossy()
                .as_ref(),
            "-o",
            library.to_string_lossy().as_ref(),
        ])
        .status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => panic!("swiftc failed to build the Network Extension XPC shim with {status}"),
        Err(error) => panic!("failed to run swiftc for the Network Extension XPC shim: {error}"),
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
    println!("cargo:rustc-link-lib=static=ordonnanz_ne_xpc");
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
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=Security");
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
