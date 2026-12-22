#!/usr/bin/env bash
# Ubuntu VM build and verification script (user-run in Parallels Ubuntu).
#
# Default: installs build prerequisites, builds the release Linux core binaries,
# validates packaging metadata and produces the installable core .deb under
# target/ubuntu-vm-packages/.
#
# Options:
#   --desktop          Also build the Tauri Linux desktop .deb (installs Node/webkit/GTK
#                      prerequisites and uses the prebuilt npm Tauri CLI).
#   --install          Install the built desktop+core .deb (or core .deb without --desktop)
#                      with sudo, verify installed users/dirs/units/CLI, and keep it installed.
#   --uninstall        Remove an installed core package (sudo dpkg -r <pkgname>).
#   --skip-deps        Do not run apt-get prerequisite installation.
#   --help             Show this help.
#
# This script does not require or write any VPN profile or credentials. The core package
# retains /etc/ordonnanz and /var/lib/ordonnanz on normal removal by design.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
mkdir -p "$root/target/tmp"
export TMPDIR="$root/target/tmp"
name=$(sed -n 's/^pkgname=//p' packaging/apk/APKBUILD)
desktop=0
install=0
uninstall=0
skip_deps=0

usage() {
    sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
    case "$arg" in
        --desktop) desktop=1 ;;
        --install) install=1 ;;
        --uninstall) uninstall=1 ;;
        --skip-deps) skip_deps=1 ;;
        --help|-h) usage; exit 0 ;;
        *) echo "unknown option: $arg (use --help)" >&2; exit 2 ;;
    esac
done

if [ "$(uname -s)" != "Linux" ]; then
    echo "this script must run inside the Linux (Ubuntu) VM" >&2
    exit 2
fi
if [ -r /etc/os-release ]; then
    . /etc/os-release
    echo "ubuntu-vm: detected ${PRETTY_NAME:-Linux}"
fi
if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    SUDO="sudo"
fi

if [ "$uninstall" -eq 1 ]; then
    $SUDO dpkg -r "$name"
    echo "removed package $name (user accounts and config/state directories are retained)"
    exit 0
fi

if [ "$skip_deps" -eq 0 ]; then
    echo "ubuntu-vm: installing core build prerequisites (sudo apt-get)"
    $SUDO apt-get update
    $SUDO apt-get install -y --no-install-recommends \
        build-essential pkg-config curl ca-certificates dpkg jq \
        iproute2 nftables libcap2-bin file
    $SUDO apt-get install -y --no-install-recommends polkitd || \
        $SUDO apt-get install -y --no-install-recommends policykit-1 || true
    if [ "$desktop" -eq 1 ]; then
        echo "ubuntu-vm: installing desktop build prerequisites"
        $SUDO apt-get install -y --no-install-recommends \
            libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev \
            patchelf libssl-dev libsoup-3.0-dev desktop-file-utils \
            libwebkit2gtk-4.1-dev || \
        $SUDO apt-get install -y --no-install-recommends \
            libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev \
            patchelf libssl-dev libsoup-3.0-dev desktop-file-utils \
            libwebkit2gtk-4.0-dev
    fi
fi

# Rust toolchain: the repository pins 1.98.0 in rust-toolchain.toml.
if [ -x "$HOME/.cargo/bin/rustup" ]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v rustup >/dev/null 2>&1; then
    echo "ubuntu-vm: installing rustup and pinned Rust 1.98.0"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
        sh -s -- -y --profile minimal --default-toolchain 1.98.0
    export PATH="$HOME/.cargo/bin:$PATH"
fi
rustup toolchain install 1.98.0 --profile minimal --component rustfmt --component clippy >/dev/null 2>&1 || true
rustc --version
cargo --version

if [ "$desktop" -eq 1 ]; then
    if ! command -v node >/dev/null 2>&1 || [ "$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)" -lt 20 ]; then
        echo "ubuntu-vm: installing Node.js 22 via NodeSource"
        if [ -n "$SUDO" ]; then
            curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO -E bash -
        else
            curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
        fi
        $SUDO apt-get install -y nodejs
    fi
    node --version
    npm --version
fi

echo "ubuntu-vm: validating packaging metadata"
cargo run --quiet --locked -p xtask -- package --check
grep -q 'org.freedesktop.policykit.owner">unix-user:ordonnanz-helper<' \
    packaging/polkit/org.ordonnanz.Helper1.policy
grep -q 'org.freedesktop.NetworkManager.enable-disable-connectivity-check' \
    packaging/polkit/50-ordonnanz-helper.rules

build_args=()
while IFS= read -r package; do
    build_args+=(-p "$package")
done < <(jq -r '.binaries[].package' packaging/artifacts.json | sort -u)
echo "ubuntu-vm: building release binaries: ${build_args[*]}"
cargo build --locked --release "${build_args[@]}"

test -x "target/release/$name"
test -x "target/release/${name}d"
test -x "target/release/${name}-server"
test -x "target/release/${name}-mcp"
test -x "target/release/${name}-helper"

echo "ubuntu-vm: running host-level unit/contract checks"
cargo test --locked -p "${name}-platform" linux_resolver
cargo test --locked -p "${name}-platform" linux_system_proxy
cargo test --locked -p "${name}-platform" helper_client
cargo test --locked -p "${name}-transport" installed_socket_marker
cargo test --locked -p "${name}-helper" --bin "${name}-helper" mark_socket_requires
cargo test --locked -p "${name}-helper" --bin "${name}-helper" shipped_polkit_action_xml
cargo test --locked -p "${name}-helper" --bin "${name}-helper" networkmanager_connectivity_suspend
cargo test --locked -p "${name}-helper" --bin "${name}-helper" shipped_polkit_rule
cargo test --locked -p xtask packaging
env "ORDONNANZ_DAEMON_BIN=$root/target/release/${name}d" \
    "ORDONNANZ_HELPER_BIN=$root/target/release/${name}-helper" \
    "ORDONNANZ_CLI_BIN=$root/target/release/$name" \
    bash tests/e2e/init-units.sh

packages_dir="$root/target/ubuntu-vm-packages"
mkdir -p "$packages_dir"
rm -f "$packages_dir"/"$name"_*.deb "$packages_dir"/*desktop*.deb 2>/dev/null || true
echo "ubuntu-vm: building core .deb"
cargo run --quiet --locked -p xtask -- package --format deb --profile release --output "$packages_dir"
core_deb=$(ls "$packages_dir"/"$name"_*.deb | head -1)
test -n "$core_deb"
dpkg-deb -I "$core_deb" | sed -n '1,20p'
dpkg-deb -c "$core_deb" | grep -E "(/usr/bin/|/usr/libexec/|systemd/|polkit)" | head -30
if dpkg-deb -c "$core_deb" | grep -q '/etc/init.d/'; then
    echo "unexpected OpenRC script inside Debian package" >&2
    exit 1
fi

if [ "$desktop" -eq 1 ]; then
    echo "ubuntu-vm: building Linux desktop UI and Tauri deb"
    # AppleDouble files from macOS copies are not UTF-8 and break Tauri's capability scan.
    find apps/ordonnanz-desktop -name '._*' -type f -delete
    if [ -f ui/desktop/package-lock.json ]; then
        npm --prefix ui/desktop ci --no-audit --no-fund
    else
        npm --prefix ui/desktop install --no-audit --no-fund
    fi
    if command -v cargo-tauri >/dev/null 2>&1; then
        (cd apps/ordonnanz-desktop && cargo tauri build --bundles deb)
    else
        echo "ubuntu-vm: using @tauri-apps/cli via npm (prebuilt binary; no cargo-tauri compile)"
        (cd apps/ordonnanz-desktop && npm exec --yes --package='@tauri-apps/cli@^2' -- tauri build --bundles deb)
    fi
    desktop_deb=$(find target/release/bundle/deb -maxdepth 1 -name '*.deb' | head -1)
    test -n "$desktop_deb"
    # Tauri names its package from productName, which matches the core package name.
    # Keep the desktop artifact separate so it never overwrites the core .deb.
    desktop_package="$packages_dir/desktop-$(basename "$desktop_deb")"
    cp "$desktop_deb" "$desktop_package"
    dpkg-deb -I "$desktop_deb" | sed -n '1,20p'
    dpkg-deb -c "$desktop_deb" | grep -E "\.desktop|/usr/bin/|icons" | head -20
    dpkg-deb -c "$desktop_deb" | grep -q 'x-scheme-handler' || true
    staging="$packages_dir/desktop-extract"
    rm -rf "$staging"
    dpkg-deb -x "$desktop_deb" "$staging"
    desktop_entry=$(find "$staging/usr/share/applications" -maxdepth 1 -type f -name '*.desktop' | head -1)
    test -n "$desktop_entry" || { echo "desktop entry missing from $desktop_deb" >&2; exit 1; }
    grep -q "^Exec=${name}-desktop" "$desktop_entry" || {
        echo "desktop entry Exec does not launch the desktop host:" >&2
        sed -n '1,20p' "$desktop_entry" >&2
        exit 1
    }
    grep -q "^TryExec=${name}-desktop" "$desktop_entry" || {
        echo "desktop entry TryExec does not name ${name}-desktop:" >&2
        sed -n '1,20p' "$desktop_entry" >&2
        exit 1
    }
    desktop_bin=$(find "$staging/usr/bin" -maxdepth 1 -type f -name "${name}-desktop" | head -1)
    if [ -n "$desktop_bin" ]; then
        if [ ! -x "$(dirname "$desktop_bin")/${name}d" ]; then
            if [ -x "/usr/bin/${name}d" ]; then
                ln -sf "/usr/bin/${name}d" "$(dirname "$desktop_bin")/${name}d"
            elif [ -x "target/release/${name}d" ]; then
                ln -sf "$root/target/release/${name}d" "$(dirname "$desktop_bin")/${name}d"
            fi
        fi
        echo "ubuntu-vm: desktop binary extracted at $desktop_bin"
        if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
            "$desktop_bin" --smoke || echo "note: desktop --smoke failed; launch $desktop_bin from an Ubuntu desktop terminal" >&2
        else
            echo "note: no graphical session detected; launch $desktop_bin from an Ubuntu desktop terminal" >&2
        fi
    fi
    cargo test --locked -p "${name}-desktop" --test desktop_packaging
fi

if [ "$install" -eq 1 ]; then
    install_package="$core_deb"
    if [ "$desktop" -eq 1 ] && [ -n "${desktop_package:-}" ]; then
        install_package="$desktop_package"
    fi
    echo "ubuntu-vm: installing $(basename "$install_package") with sudo dpkg -i"
    $SUDO dpkg -i "$install_package"
    for binary in "$name" "${name}d" "${name}-server" "${name}-mcp"; do
        test -x "/usr/bin/$binary"
    done
    if [ "$desktop" -eq 1 ]; then
        test -x "/usr/bin/${name}-desktop"
    fi
    test -x "/usr/libexec/${name}-helper"
    if [ "$desktop" -eq 1 ]; then
        desktop_entry="/usr/share/applications/${name}.desktop"
        test -e "$desktop_entry" || { echo "installed desktop entry missing: $desktop_entry" >&2; exit 1; }
        grep -q "^Exec=${name}-desktop" "$desktop_entry" || {
            echo "installed desktop Exec does not launch ${name}-desktop" >&2
            sed -n '1,20p' "$desktop_entry" >&2
            exit 1
        }
        grep -q "^TryExec=${name}-desktop" "$desktop_entry" || {
            echo "installed desktop TryExec does not name ${name}-desktop" >&2
            exit 1
        }
    fi
    getent passwd "$name" >/dev/null
    getent passwd "${name}-helper" >/dev/null
    test "$(stat -c %a "/etc/$name/profiles")" = "750"
    test "$(stat -c %a "/var/lib/$name")" = "700"
    test "$(stat -c %a "/var/lib/${name}-helper")" = "700"
    test -e "/usr/lib/systemd/system/${name}-helper.service"
    test -e "/usr/lib/systemd/user/${name}d.service"
    test ! -e "/etc/init.d/${name}d"
    grep -q 'org.freedesktop.policykit.owner">unix-user:ordonnanz-helper<' \
        /usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy
    test -e /usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
    grep -q 'org.freedesktop.NetworkManager.enable-disable-connectivity-check' \
        /usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
    "/usr/bin/$name" --version
    $SUDO systemctl daemon-reload
    $SUDO systemctl enable "${name}-helper.service" >/dev/null 2>&1 || true
    $SUDO systemctl restart "${name}-helper.service" || echo "note: enable/start ${name}-helper.service manually if systemd is available" >&2
    test -e "/usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules"
    if [ -n "${desktop_bin:-}" ] && [ ! -e "$(dirname "$desktop_bin")/${name}d" ] && [ -x "/usr/bin/${name}d" ]; then
        ln -sf "/usr/bin/${name}d" "$(dirname "$desktop_bin")/${name}d"
    fi
    if [ "$desktop" -eq 1 ]; then
        echo "ubuntu-vm: installed $name desktop+core; launch /usr/bin/${name}-desktop or target/ubuntu-vm-packages/desktop-extract/usr/bin/${name}-desktop; use --uninstall to remove"
    else
        echo "ubuntu-vm: installed $name (helper service started when systemd is available); verify GUI/session manually, then use --uninstall to remove"
    fi
fi

echo "ubuntu-vm: build artifacts:"
ls -lh "$packages_dir"/*.deb
echo "ubuntu-vm: OK"