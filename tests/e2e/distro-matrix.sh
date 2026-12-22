#!/usr/bin/env bash
# Cross-distribution package verification matrix (UI-64).
#
# Builds and verifies distro-native packages inside containers using each distribution's
# tooling: Debian/Ubuntu (.deb), Fedora and openSUSE (.rpm), Arch (pacman package). Alpine
# has its own tests/e2e/alpine.sh (abuild/apk). Requires a reachable Docker daemon; exits 77
# when unavailable so callers can mark the matrix blocked instead of passed.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "blocked: Docker daemon is unavailable; cross-distro package verification was not run" >&2
    exit 77
fi
version=$(awk -F'"' '/^version *=/{print $2; exit}' "$root/Cargo.toml")
name=$(sed -n 's/^pkgname=//p' "$root/packaging/apk/APKBUILD")
target=${1:-all}

run_image() {
    image=$1 script=$2
    echo "== $image ($script) =="
    docker run --rm \
        -v "$root":/work:ro \
        -e "VERSION=$version" \
        -e "NAME=$name" \
        --workdir /work \
        "$image" /bin/sh "/work/tests/e2e/distro/$script"
}

case "$target" in
    all)
        run_image "debian:12" debian.sh
        run_image "ubuntu:24.04" debian.sh
        run_image "fedora:41" rpm.sh
        run_image "opensuse/tumbleweed" rpm.sh
        run_image "archlinux:latest" arch.sh
        "$root/tests/e2e/alpine.sh"
        ;;
    debian) run_image "debian:12" debian.sh ;;
    ubuntu) run_image "ubuntu:24.04" debian.sh ;;
    fedora) run_image "fedora:41" rpm.sh ;;
    opensuse) run_image "opensuse/tumbleweed" rpm.sh ;;
    arch) run_image "archlinux:latest" arch.sh ;;
    alpine) "$root/tests/e2e/alpine.sh" ;;
    *)
        echo "usage: $0 [all|debian|ubuntu|fedora|opensuse|arch|alpine]" >&2
        exit 2
        ;;
esac
echo "ok: requested cross-distro package verification completed"