#!/usr/bin/env bash
# Alpine Linux support verification (UI-63): builds the apk with abuild in an Alpine
# container, installs it, checks musl binaries, users, directories, OpenRC scripts and
# capability setup, verifies daemon/helper sockets, then removes the package.
#
# Requires a reachable Docker daemon. When Docker is unavailable this exits 77 (blocked)
# so harnesses can distinguish "not run" from "failed".
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "blocked: Docker daemon is unavailable; Alpine package verification was not run" >&2
    exit 77
fi
image=${ORDONNANZ_ALPINE_IMAGE:-alpine:3.23}
version=$(awk -F'"' '/^version *=/{print $2; exit}' "$root/Cargo.toml")
name=$(sed -n 's/^pkgname=//p' "$root/packaging/apk/APKBUILD")
if [ -z "$version" ] || [ -z "$name" ]; then
    echo "cannot read workspace version or APKBUILD pkgname" >&2
    exit 1
fi

output_mount=()
if [ -n "${ORDONNANZ_DISTRIBUTION_OUTPUT:-}" ]; then
    mkdir -p "$ORDONNANZ_DISTRIBUTION_OUTPUT"
    output=$(cd "$ORDONNANZ_DISTRIBUTION_OUTPUT" && pwd)
    output_mount=(-v "$output:/out")
fi

docker run --rm -i \
    --privileged \
    --device /dev/net/tun \
    -v "$root":/work:ro \
    "${output_mount[@]}" \
    -e "VERSION=$version" \
    -e "NAME=$name" \
    -e SOURCE_DATE_EPOCH \
    -e CARGO_BUILD_JOBS \
    --workdir /work \
    "$image" /bin/sh -eu <<'INNER'
apk add --no-cache \
    abuild build-base cargo rust musl-dev gcc pkgconf tar curl \
    iproute2 nftables openresolv ca-certificates libcap-setcap openrc polkit-common
. /work/tests/e2e/distro/toolchain.sh

addgroup -S abuild 2>/dev/null || true
adduser -D -s /bin/sh -G abuild builder 2>/dev/null || true
export HOME=/home/builder

aports=/tmp/aports
packages=/tmp/packages
source_dir="/tmp/$NAME-$VERSION"
mkdir -p "$aports" "$packages" "$source_dir"
tar -C /work \
    --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.opencode \
    --exclude=./node_modules --exclude=./ui/desktop/node_modules \
    --exclude=./apps/ordonnanz-desktop/node_modules \
    --exclude=./examples/specs/full-core-spec/repos \
    -cf - . | tar -C "$source_dir" -xf -

# Vendor Rust crates when network access permits; APKBUILD supports vendored/offline and
# online cargo builds.
if (cd "$source_dir" && HOME=/root cargo vendor vendor >/dev/null 2>&1); then
    echo "vendored crates for offline musl build"
else
    rm -rf "$source_dir/vendor"
    echo "note: cargo vendor unavailable (network); abuild will fetch crates during build" >&2
fi
chown -R builder:abuild /tmp/"$NAME-$VERSION"

tar -C /tmp -czf "$aports/$NAME-$VERSION.tar.gz" "$NAME-$VERSION"
cp /work/packaging/apk/APKBUILD "$aports/APKBUILD"
cp /work/packaging/apk/"$NAME".pre-install "$aports/"
cp /work/packaging/apk/"$NAME".post-install "$aports/"
cp /work/packaging/apk/"$NAME".pre-deinstall "$aports/"
sed -i "s/@VERSION@/$VERSION/g" "$aports/APKBUILD"
chown -R builder:abuild "$aports" "$packages"

su builder -s /bin/sh -c "export HOME=/home/builder; cd $aports && abuild-keygen -a -n"
cp /home/builder/.abuild/*.rsa.pub /etc/apk/keys/
chmod 0644 /etc/apk/keys/*.rsa.pub
su builder -s /bin/sh -c "export PATH=/opt/ordonnanz-toolchain/cargo/bin:\$PATH; cd $aports && abuild checksum && abuild -r -P $packages"

apk_files=$(find "$packages" -name '*.apk' ! -name '*-doc.apk' | tr '\n' ' ')
apk add --allow-untrusted $apk_files

test -x /usr/bin/"$NAME"
test -x /usr/bin/"$NAME"d
test -x /usr/bin/"$NAME"-server
test -x /usr/bin/"$NAME"-mcp
test -x /usr/libexec/"$NAME"-helper
"/usr/bin/$NAME" --version | grep -F "$VERSION"
getent passwd "$NAME" >/dev/null
getent passwd "$NAME-helper" >/dev/null
test -x /etc/init.d/"$NAME"d
test -x /etc/init.d/"$NAME"-helper
test ! -e /usr/lib/systemd/system/"$NAME"-helper.service
test ! -e /usr/lib/systemd/user/"$NAME"d.service
sh -n /etc/init.d/"$NAME"d
sh -n /etc/init.d/"$NAME"-helper
test "$(stat -c %a /etc/"$NAME"/profiles)" = "750"
test "$(stat -c %a /var/lib/"$NAME")" = "700"
if command -v getcap >/dev/null 2>&1; then
    getcap /usr/libexec/"$NAME"-helper | grep -q cap_net_admin
fi

run_dir=/run/"$NAME"
mkdir -p "$run_dir/daemon"
chown "$NAME"-helper:"$NAME"-helper "$run_dir"
chmod 0755 "$run_dir"
chown "$NAME":"$NAME" "$run_dir/daemon"
chmod 0700 "$run_dir/daemon"

su -s /bin/sh "$NAME"-helper -c "/usr/libexec/$NAME-helper $run_dir/helper.sock >/tmp/helper.log 2>&1 &"
for _ in $(seq 1 100); do [ -S "$run_dir/helper.sock" ] && break; sleep 0.05; done
test -S "$run_dir/helper.sock"
test "$(stat -c %a "$run_dir/helper.sock")" = "666"

mkdir -p /tmp/"$NAME"-state /tmp/"$NAME"-profiles
chown "$NAME":"$NAME" /tmp/"$NAME"-state /tmp/"$NAME"-profiles
chmod 0700 /tmp/"$NAME"-state /tmp/"$NAME"-profiles
su -s /bin/sh "$NAME" -c "/usr/bin/${NAME}d serve --socket $run_dir/daemon/control.sock --profiles-dir /tmp/${NAME}-profiles --state-dir /tmp/${NAME}-state --helper-socket $run_dir/helper.sock" >/tmp/daemon.log 2>&1 &
for _ in $(seq 1 100); do [ -S "$run_dir/daemon/control.sock" ] && break; sleep 0.05; done
test -S "$run_dir/daemon/control.sock"
test "$(stat -c %a "$run_dir/daemon/control.sock")" = "600"
pkill -TERM "$NAME"d 2>/dev/null || true
pkill -TERM "$NAME"-helper 2>/dev/null || true

apk del "$NAME"
test ! -e /usr/bin/"$NAME"d
test ! -e /usr/libexec/"$NAME"-helper
test ! -e /etc/init.d/"$NAME"d
test ! -e /etc/init.d/"$NAME"-helper
if [ -d /out ]; then
    package=$(find "$packages" -type f -name "$NAME-$VERSION-*.apk" ! -name '*-doc.apk')
    test -n "$package"
    test "$(printf '%s\n' "$package" | wc -l)" -eq 1
    test -f "$package"
    cp "$package" /out/
fi
echo "ok: Alpine apk build/install/OpenRC/socket contract verified"
INNER
