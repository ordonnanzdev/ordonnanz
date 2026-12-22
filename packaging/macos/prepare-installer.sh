#!/bin/bash
# Prepare a trusted local Ordonnanz installer after verifying its checksum.
set -euo pipefail

if [[ $(/usr/bin/uname -s) != Darwin ]]; then
    printf 'This script runs on macOS only.\n' >&2
    exit 1
fi

installer_dir=$(cd -P -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")" && pwd)
shopt -s nullglob
packages=()
for candidate in "$installer_dir"/ordonnanz-*-macos-{arm64,x64}.pkg; do
    if [[ -f "$candidate" && ! -L "$candidate" ]]; then
        packages+=("$candidate")
    fi
done

if [[ ${#packages[@]} -ne 1 ]]; then
    printf 'Keep exactly one Ordonnanz macOS PKG beside this script and try again.\n' >&2
    exit 1
fi

package=${packages[0]}
if ! attributes=$(/usr/bin/xattr "$package" 2>/dev/null); then
    printf 'Could not read the installer attributes. Check that you can access the PKG.\n' >&2
    exit 1
fi

if /usr/bin/grep -Fxq com.apple.quarantine <<< "$attributes"; then
    if ! /usr/bin/xattr -d com.apple.quarantine "$package" 2>/dev/null; then
        printf 'Could not remove quarantine. Check that you can modify the PKG.\n' >&2
        exit 1
    fi
    printf 'Removed quarantine from %s.\n' "${package##*/}"
else
    printf 'No quarantine attribute on %s.\n' "${package##*/}"
fi
