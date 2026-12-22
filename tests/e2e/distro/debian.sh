#!/bin/sh
# Build, install, verify and remove the Debian package inside a Debian/Ubuntu container.
set -eu
: "${VERSION:?}"
: "${NAME:?}"
export DEBIAN_FRONTEND=noninteractive
apt-get update >/dev/null
apt-get install -y --no-install-recommends \
    ca-certificates curl build-essential pkg-config dpkg iproute2 nftables >/dev/null
. /work/tests/e2e/distro/toolchain.sh

rm -rf /tmp/src /tmp/packages
mkdir -p /tmp/src
tar -C /work \
    --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.opencode \
    --exclude=./node_modules --exclude=./ui/desktop/node_modules \
    --exclude=./apps/ordonnanz-desktop/node_modules \
    --exclude=./examples/specs/full-core-spec/repos \
    -cf - . | tar -C /tmp/src -xf -
cd /tmp/src
cargo build --locked --release -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp
cargo run --quiet --locked -p xtask -- package --format deb --profile release --output /tmp/packages
deb=$(find /tmp/packages -name '*.deb' | head -1)
test -n "$deb"
dpkg -i "$deb" >/dev/null

for binary in "$NAME" "$NAME"d "$NAME"-server "$NAME"-mcp; do
    test -x "/usr/bin/$binary"
done
test -x "/usr/libexec/$NAME-helper"
"/usr/bin/$NAME" --version | grep -F "$VERSION"
getent passwd "$NAME" >/dev/null
getent passwd "$NAME-helper" >/dev/null
test "$(stat -c %a "/etc/$NAME/profiles")" = "750"
test "$(stat -c %a "/var/lib/$NAME")" = "700"
test -e "/usr/lib/systemd/system/$NAME-helper.service"
test -e "/usr/lib/systemd/user/$NAME"d.service
test ! -e "/etc/init.d/$NAME"d
test ! -e "/etc/init.d/$NAME-helper"
dpkg -r "$NAME" >/dev/null
test ! -e "/usr/bin/$NAME"d
test ! -e "/usr/libexec/$NAME-helper"
if [ -d /out ]; then
    cp "$deb" /out/
fi
echo "ok: $NAME deb installed and removed on $(. /etc/os-release && echo "$ID")"
