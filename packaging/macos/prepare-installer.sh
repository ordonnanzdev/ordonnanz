#!/bin/bash
# Prepare unsigned Ordonnanz installers on macOS.
set -euo pipefail

if [[ $(/usr/bin/uname -s) != Darwin ]]; then
    printf 'This script runs on macOS only.\n' >&2
    exit 1
fi

installer_dir=$(cd -P -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")" && pwd)
shopt -s nullglob
packages=()
for candidate in "$installer_dir"/ordonnanz-*.pkg; do
    if [[ -f "$candidate" && ! -L "$candidate" ]]; then
        packages+=("$candidate")
    fi
done

if [[ ${#packages[@]} -eq 0 ]]; then
    printf 'No Ordonnanz macOS PKG found beside this script. Put the downloaded PKG in the same folder and try again.\n' >&2
    exit 1
fi

failed=0
for package in "${packages[@]}"; do
    if ! attributes=$(/usr/bin/xattr "$package" 2>/dev/null); then
        printf 'Could not read the macOS attributes for %s. Check that you can access the PKG.\n' "${package##*/}" >&2
        failed=1
        continue
    fi

    if /usr/bin/grep -Fxq com.apple.quarantine <<< "$attributes"; then
        if ! /usr/bin/xattr -d com.apple.quarantine "$package" 2>/dev/null; then
            printf 'Could not remove the macOS quarantine flag from %s. Check that you can modify the PKG.\n' "${package##*/}" >&2
            failed=1
            continue
        fi
        printf 'Removed the macOS quarantine flag from %s. The installer is ready to open.\n' "${package##*/}"
    else
        printf 'No macOS quarantine flag on %s. The installer is ready to open.\n' "${package##*/}"
    fi
done

exit "$failed"
