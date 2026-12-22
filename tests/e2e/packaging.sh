#!/usr/bin/env bash
# Container/root verification for X-07 packaging: validate all definitions, build deb and
# deterministic static archives, install/uninstall the deb with dpkg, extract/remove the
# static archive, and compare two static builds byte-for-byte.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
if [ -d /usr/local/cargo/bin ]; then
    export PATH="/usr/local/cargo/bin:$PATH"
fi
cd "$root"

out=$(mktemp -d)
cleanup() {
    dpkg -r ordonnanz >/dev/null 2>&1 || true
    rm -rf "$out"
}
trap cleanup EXIT

cargo run --quiet --locked -p xtask -- package --check
cargo build --locked -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp
cargo run --quiet --locked -p xtask -- package --format all --profile debug --output "$out/packages"

deb=$(ls "$out/packages"/ordonnanz_*.deb)
static=$(ls "$out/packages"/ordonnanz-*.tar.gz)
test -f "$deb"
test -f "$static"
test -f "$out/packages"/ordonnanz-*-deb.metadata.json
test -f "$out/packages"/ordonnanz-*-static.metadata.json
grep -q '"format": "deb"' "$out/packages"/ordonnanz-*-deb.metadata.json
grep -q '"format": "static"' "$out/packages"/ordonnanz-*-static.metadata.json
grep -q '"sha256":' "$out/packages"/ordonnanz-*-deb.metadata.json

dpkg -i "$deb"
dpkg -s ordonnanz | grep -q 'Status: install ok installed'
installed=(
    /usr/bin/ordonnanz
    /usr/bin/ordonnanzd
    /usr/bin/ordonnanz-server
    /usr/bin/ordonnanz-mcp
    /usr/libexec/ordonnanz-helper
    /usr/lib/systemd/user/ordonnanzd.service
    /usr/lib/systemd/system/ordonnanz-helper.service
    /usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy
    /usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
    /usr/share/doc/ordonnanz/artifacts.json
)
for path in "${installed[@]}"; do
    test -e "$path" || { echo "missing installed file: $path" >&2; exit 1; }
done
test -x /usr/libexec/ordonnanz-helper
test ! -e /etc/init.d/ordonnanzd
test ! -e /etc/init.d/ordonnanz-helper
test "$(stat -c '%a' /usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy)" = "644"
grep -q 'org.freedesktop.policykit.owner">unix-user:ordonnanz-helper<' \
    /usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy
test "$(stat -c '%a' /usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules)" = "644"
grep -q 'org.freedesktop.NetworkManager.enable-disable-connectivity-check' \
    /usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
grep -q 'subject.user == "ordonnanz-helper"' \
    /usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
test "$(stat -c '%a' /var/lib/ordonnanz)" = "700"
test "$(stat -c '%a' /var/lib/ordonnanz-helper)" = "700"
test "$(stat -c '%a' /etc/ordonnanz/profiles)" = "750"
/usr/bin/ordonnanz --version | grep -q 'ordonnanz'
getent passwd ordonnanz-helper >/dev/null
getent passwd ordonnanz >/dev/null
dpkg -L ordonnanz | grep -q '/usr/bin/ordonnanzd'

dpkg -r ordonnanz
if dpkg -l ordonnanz 2>/dev/null | grep -q '^ii'; then
    echo "package is still installed after dpkg -r" >&2
    exit 1
fi
for path in "${installed[@]}"; do
    test ! -e "$path" || { echo "left behind after uninstall: $path" >&2; exit 1; }
done

mkdir -p "$out/static"
tar -xzf "$static" -C "$out/static"
static_files=(
    usr/bin/ordonnanz
    usr/bin/ordonnanzd
    usr/bin/ordonnanz-server
    usr/bin/ordonnanz-mcp
    usr/libexec/ordonnanz-helper
    usr/lib/systemd/user/ordonnanzd.service
    usr/lib/systemd/system/ordonnanz-helper.service
    etc/init.d/ordonnanzd
    etc/init.d/ordonnanz-helper
    usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy
    usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules
    usr/share/doc/ordonnanz/artifacts.json
)
for path in "${static_files[@]}"; do
    test -e "$out/static/$path" || { echo "missing static file: $path" >&2; exit 1; }
done
test -x "$out/static/usr/bin/ordonnanz"
test -x "$out/static/usr/libexec/ordonnanz-helper"
rm -rf "$out/static"
test ! -e "$out/static"

cargo run --quiet --locked -p xtask -- package --format static --profile debug --output "$out/packages2" >/dev/null
static2=$(ls "$out/packages2"/ordonnanz-*.tar.gz)
cmp "$static" "$static2"
echo "ok: packaging deb install/uninstall and deterministic static archive verified"
