#!/bin/bash
# Build one unsigned per-architecture macOS distribution PKG without codesigning.
# Usage: packaging/macos/package-unsigned.sh APP ARCH LABEL [REPO_ROOT]
#   APP       built ordonnanz.app bundle for ARCH
#   ARCH      arm64 or x86_64
#   LABEL     deliverable label, arm64 or x64
#   REPO_ROOT workspace root (defaults to this script's repository)
set -euo pipefail

app_src=${1:?app bundle}
arch=${2:?expected architecture (arm64 or x86_64)}
label=${3:?deliverable label (arm64 or x64)}
script_dir=$(cd -P -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=${4:-$(cd -P -- "$script_dir/../.." && pwd)}

case "$arch" in arm64|x86_64) ;; *) echo "unexpected architecture argument: $arch" >&2; exit 1;; esac
case "$label" in arm64|x64) ;; *) echo "unexpected label argument: $label" >&2; exit 1;; esac
app_src=$(cd -P -- "$(/usr/bin/dirname -- "$app_src")" && pwd)/$(/usr/bin/basename -- "$app_src")

cd "$repo_root"
out_dir="$repo_root/target/unsigned-macos"
mkdir -p "$out_dir"
version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$app_src/Contents/Info.plist")
case "$version" in ''|*[!0-9.]*) echo "unexpected bundle version: $version" >&2; exit 1;; esac
actual_arch=$(/usr/bin/lipo -archs "$app_src/Contents/MacOS/ordonnanz-desktop")
test "$actual_arch" = "$arch" || { echo "unexpected architecture: $actual_arch != $arch" >&2; exit 1; }
for extension in \
    "$app_src/Contents/PlugIns/OrdonnanzWidgets.appex/Contents/MacOS/OrdonnanzWidgets" \
    "$app_src/Contents/Library/SystemExtensions/org.ordonnanz.desktop.packet-tunnel.systemextension/Contents/MacOS/OrdonnanzPacketTunnel"; do
    test -f "$extension" || { echo "missing native extension: $extension" >&2; exit 1; }
    test "$(/usr/bin/lipo -archs "$extension")" = "$arch" || {
        echo "unexpected extension architecture: $extension" >&2
        exit 1
    }
done

stage=$(mktemp -d "${TMPDIR:-/tmp}/ordonnanz-pkg.XXXXXX")
trap 'rm -rf "$stage"' EXIT
root="$stage/root"
app="$root/Applications/ordonnanz.app"
helper="$root/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper"
mkdir -p "$root/Applications" "$root/Library/PrivilegedHelperTools" "$stage/scripts"

/usr/bin/ditto --noextattr --noacl --norsrc "$app_src" "$app"
# Keep the bundle unsigned: no Developer ID seal, no ad-hoc CodeResources directory.
find "$app" -name _CodeSignature -type d -prune -exec /bin/rm -rf {} +
# Remove compiler debug maps that retain the local build paths.
find "$app" -type f -perm -111 -exec /usr/bin/strip -S {} +
for script in preinstall archive-previous postinstall; do
    /usr/bin/install -m 755 "packaging/macos/scripts/$script" "$stage/scripts/$script"
done
for name in ordonnanz-desktop ordonnanz ordonnanzd ordonnanz-helper ordonnanz-server ordonnanz-mcp; do
    bin="$app/Contents/MacOS/$name"
    test -f "$bin" && test ! -L "$bin" && test -x "$bin"
    /bin/chmod 755 "$bin"
    test "$(/usr/bin/lipo -archs "$bin")" = "$arch" || { echo "unexpected binary architecture: $bin" >&2; exit 1; }
done
mkdir -p "$(dirname "$helper")"
/bin/cp "$app/Contents/MacOS/ordonnanz-helper" "$helper"
/bin/chmod 755 "$helper"
/usr/bin/xattr -cr "$root" "$stage/scripts"

/usr/bin/plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist" | grep -Fx "org.ordonnanz.desktop" >/dev/null

pkgbuild --root "$root" --install-location / --ownership recommended \
    --identifier org.ordonnanz.desktop.pkg --version "$version" \
    --component-plist packaging/macos/components.plist --scripts "$stage/scripts" \
    "$stage/desktop.pkg" >/dev/null

pkgutil --expand "$stage/desktop.pkg" "$stage/expanded"
python3 "$script_dir/clean_pkg.py" "$stage/expanded"
pkgutil --flatten "$stage/expanded" "$stage/clean-desktop.pkg"
mv "$stage/clean-desktop.pkg" "$stage/desktop.pkg"
rm -rf "$stage/expanded"
metadata=$(pkgutil --payload-files "$stage/desktop.pkg" | grep -E '/\._|/\.DS_Store' || true)
if [ -n "$metadata" ]; then
    printf 'Unexpected metadata in payload: %s\n' "$metadata" >&2
    exit 1
fi

sed -e "s/@VERSION@/$version/g" -e "s/@ARCH@/$arch/g" packaging/macos/distribution.xml > "$stage/Distribution"
productbuild --distribution "$stage/Distribution" --resources packaging/macos/resources \
    --package-path "$stage" "$stage/installer.pkg" >/dev/null
pkgutil --expand-full "$stage/installer.pkg" "$stage/check"
for page in welcome conclusion; do
    cmp "packaging/macos/resources/$page.html" "$stage/check/Resources/$page.html"
done
component="$stage/check/desktop.pkg"
payload_app="$component/Payload/Applications/ordonnanz.app"
metadata=$(find "$stage/check" \( -name '._*' -o -name '.DS_Store' \))
if [ -n "$metadata" ]; then
    echo "Unexpected metadata in expanded installer:" >&2
    printf '%s\n' "$metadata" >&2
    exit 1
fi
signature_dirs=$(find "$payload_app" -name _CodeSignature -type d)
if [ -n "$signature_dirs" ]; then
    echo "Unexpected code signature directory in payload" >&2
    exit 1
fi
cmp "$helper" "$component/Payload/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper"
for script in preinstall archive-previous postinstall; do
    cmp "packaging/macos/scripts/$script" "$component/Scripts/$script"
done
for name in ordonnanz-desktop ordonnanz ordonnanzd ordonnanz-helper ordonnanz-server ordonnanz-mcp; do
    cmp "$app/Contents/MacOS/$name" "$payload_app/Contents/MacOS/$name"
done
test "$(/usr/bin/lipo -archs "$payload_app/Contents/MacOS/ordonnanz-desktop")" = "$arch"

final="$out_dir/ordonnanz-$version-macos-$label-unsigned.pkg"
mv "$stage/installer.pkg" "$final"
echo "unsigned macos $label: $final"
