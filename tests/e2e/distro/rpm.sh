#!/bin/sh
# Build, install, verify and remove the RPM package inside Fedora or openSUSE.
set -eu
: "${VERSION:?}"
: "${NAME:?}"
if command -v dnf >/dev/null 2>&1; then
    dnf install -y cargo rust gcc iproute nftables systemd-rpm-macros rpm-build shadow-utils polkit >/dev/null
else
    zypper -n --quiet install cargo rust gcc iproute2 nftables rpm-build shadow polkit >/dev/null
fi

rm -rf /tmp/src /tmp/rpmbuild
mkdir -p /tmp/src
tar -C /work \
    --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.opencode \
    --exclude=./node_modules --exclude=./ui/desktop/node_modules \
    --exclude=./apps/ordonnanz-desktop/node_modules \
    --exclude=./examples/specs/full-core-spec/repos \
    -cf - . | tar -C /tmp/src -xf -
cd /tmp/src
mkdir -p /tmp/rpmbuild/SOURCES /tmp/rpmbuild/SPECS
tar --exclude=./target --exclude=./.git --exclude=./.local --exclude=./.opencode \
    --exclude=./node_modules --exclude=./ui/desktop/node_modules \
    --exclude=./apps/ordonnanz-desktop/node_modules \
    --exclude=./examples/specs/full-core-spec/repos \
    -C /tmp -czf "/tmp/rpmbuild/SOURCES/$NAME-$VERSION.tar.gz" \
    --transform "s,^src,$NAME-$VERSION," src
sed "s/@VERSION@/$VERSION/g" packaging/rpm/*.spec > /tmp/rpmbuild/SPECS/"$NAME".spec
rpmbuild --define "_topdir /tmp/rpmbuild" -bb /tmp/rpmbuild/SPECS/"$NAME".spec >/dev/null
rpm -Uvh /tmp/rpmbuild/RPMS/*/*.rpm >/dev/null

for binary in "$NAME" "$NAME"d "$NAME"-server "$NAME"-mcp; do
    test -x "/usr/bin/$binary"
done
test -x "/usr/libexec/$NAME-helper"
getent passwd "$NAME" >/dev/null
getent passwd "$NAME-helper" >/dev/null
test "$(stat -c %a "/etc/$NAME/profiles")" = "750"
test "$(stat -c %a "/var/lib/$NAME")" = "700"
test -e "/usr/lib/systemd/system/$NAME-helper.service"
test -e "/usr/lib/systemd/user/$NAME"d.service
test ! -e "/etc/init.d/$NAME"d
rpm -e "$NAME" >/dev/null
test ! -e "/usr/bin/$NAME"d
test ! -e "/usr/libexec/$NAME-helper"
echo "ok: $NAME rpm installed and removed on $(. /etc/os-release && echo "$ID")"