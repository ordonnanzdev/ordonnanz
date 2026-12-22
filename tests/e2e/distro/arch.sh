#!/bin/sh
# Build, install, verify and remove the Arch package inside an Arch Linux container.
set -eu
: "${VERSION:?}"
: "${NAME:?}"
pacman -Syu --noconfirm --needed base-devel curl ca-certificates cargo rust gcc pkgconf iproute2 nftables polkit >/dev/null
. /work/tests/e2e/distro/toolchain.sh
useradd -m builder 2>/dev/null || true

rm -rf /tmp/build "/tmp/$NAME-$VERSION"
cd /tmp
mkdir -p "/tmp/$NAME-$VERSION"
tar -C /work \
    --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.opencode \
    --exclude=./node_modules --exclude=./ui/desktop/node_modules \
    --exclude=./apps/ordonnanz-desktop/node_modules \
    --exclude=./examples/specs/full-core-spec/repos \
    -cf - . | tar -C "/tmp/$NAME-$VERSION" -xf -
# The package source is the repository tarball with pkgname-pkgver top directory.
tar --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.opencode \
    --exclude=./node_modules --exclude=./ui/desktop/node_modules \
    --exclude=./apps/ordonnanz-desktop/node_modules \
    --exclude=./examples/specs/full-core-spec/repos \
    -C /tmp -czf "/tmp/$NAME-$VERSION.tar.gz" "$NAME-$VERSION"
mkdir -p /tmp/build
cp /tmp/"$NAME-$VERSION.tar.gz" /tmp/build/
cp /work/packaging/arch/PKGBUILD /tmp/build/PKGBUILD
cp /work/packaging/arch/*.install /tmp/build/
sed -i "s/@VERSION@/$VERSION/g" /tmp/build/PKGBUILD
checksum=$(sha256sum "/tmp/build/$NAME-$VERSION.tar.gz" | awk '{print $1}')
sed -i "s/@SHA256SUMS@/$checksum/" /tmp/build/PKGBUILD
chown -R builder:builder /tmp/build

su builder -s /bin/sh -c 'export PATH="/opt/ordonnanz-toolchain/cargo/bin:$PATH"; cd /tmp/build && makepkg -f'
set -- /tmp/build/"$NAME-$VERSION-"*.pkg.tar.zst
test "$#" -eq 1
package=$1
test -f "$package"
pacman -U --noconfirm "$package" >/dev/null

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
pacman -R --noconfirm "$NAME" >/dev/null
test ! -e "/usr/bin/$NAME"d
test ! -e "/usr/libexec/$NAME-helper"
if [ -d /out ]; then
    cp "$package" /out/
fi
echo "ok: $NAME pacman package installed and removed on Arch Linux"
