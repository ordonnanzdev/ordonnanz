#!/bin/bash
# Build fresh unsigned local macOS installers for either or both architectures.
# Usage: packaging/macos/build-unsigned.sh [all|arm64|x64]
# Output: target/unsigned-macos/ordonnanz-<version>-macos-<label>-unsigned.pkg
set -euo pipefail

repo_root=$(cd -P -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
script_dir="$repo_root/packaging/macos"
cd "$repo_root"

if [[ $(/usr/bin/uname -s) != Darwin ]]; then
    printf 'This script runs on macOS only.\n' >&2
    exit 1
fi

requested=${1:-all}
case "$requested" in
    all|arm64|x64) ;;
    *) printf 'Usage: %s [all|arm64|x64]\n' "${BASH_SOURCE[0]}" >&2; exit 2 ;;
esac

export PATH="$HOME/.cargo/bin:$PATH"
unset APPLE_SIGNING_IDENTITY ORDONNANZ_WIDGET_SIGN_IDENTITY APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD || true
export RUSTFLAGS="--remap-path-prefix=$repo_root/target=/target --remap-path-prefix=$repo_root=/workspace/ordonnanz --remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME/.rustup=/rustup --remap-path-prefix=$HOME=/home/user --remap-path-prefix=/opt/homebrew/Cellar/rust/1.98.0=/rust"

temp_root=$(mktemp -d "${TMPDIR:-/tmp}/ordonnanz-unsigned-build.XXXXXX")
trap 'rm -rf "$temp_root"; rm -f "$repo_root"/apps/ordonnanz-desktop/tauri.unsigned-*.json' EXIT
shim="$temp_root/codesign-shim"
mkdir -p "$shim"
printf '#!/bin/sh\nexit 0\n' > "$shim/codesign"
chmod 755 "$shim/codesign"

echo "HEAD=$(git rev-parse HEAD)"
npm --prefix ui/desktop run build

build_arm64() {
    echo "Building unsigned arm64 installer"
    cargo build --locked --release -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-mcp -p ordonnanz-server
    python3 .github/scripts/tauri_ci_config.py --output apps/ordonnanz-desktop/tauri.unsigned-arm64.json
    (cd apps/ordonnanz-desktop && PATH="$shim:$PATH" cargo tauri build --ci --bundles app --no-sign --config tauri.unsigned-arm64.json)
    rm -f apps/ordonnanz-desktop/tauri.unsigned-arm64.json
    local app=target/release/bundle/macos/ordonnanz.app
    test "$(/usr/bin/lipo -archs "$app/Contents/MacOS/ordonnanz-desktop")" = arm64
    "$app/Contents/MacOS/ordonnanz-desktop" --smoke
    bash "$script_dir/package-unsigned.sh" "$repo_root/$app" arm64 arm64 "$repo_root"
}

build_x64() {
    echo "Building unsigned x64 installer"
    cargo build --locked --release --target x86_64-apple-darwin -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-mcp -p ordonnanz-server
    python3 .github/scripts/tauri_ci_config.py --target x86_64-apple-darwin --output apps/ordonnanz-desktop/tauri.unsigned-x64.json
    (cd apps/ordonnanz-desktop && PATH="$shim:$PATH" cargo tauri build --ci --bundles app --no-sign --target x86_64-apple-darwin --config tauri.unsigned-x64.json)
    rm -f apps/ordonnanz-desktop/tauri.unsigned-x64.json
    local app=target/x86_64-apple-darwin/release/bundle/macos/ordonnanz.app
    test "$(/usr/bin/lipo -archs "$app/Contents/MacOS/ordonnanz-desktop")" = x86_64
    "$app/Contents/MacOS/ordonnanz-desktop" --smoke
    bash "$script_dir/package-unsigned.sh" "$repo_root/$app" x86_64 x64 "$repo_root"
}

case "$requested" in
    all) build_arm64; build_x64 ;;
    arm64) build_arm64 ;;
    x64) build_x64 ;;
esac

( cd target/unsigned-macos && for pkg in ./*.pkg; do shasum -a 256 "${pkg#./}"; done > SHA256SUMS && cat SHA256SUMS )
echo "Unsigned local installers are in $repo_root/target/unsigned-macos"
