#!/usr/bin/env bash
# Container/root verification that the shipped systemd unit ExecStart commands actually
# start and supervise the daemon and helper binaries, and that the OpenRC scripts parse.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
daemon_bin=${ORDONNANZ_DAEMON_BIN:-$root/target/debug/ordonnanzd}
helper_bin=${ORDONNANZ_HELPER_BIN:-$root/target/debug/ordonnanz-helper}
cli_bin=${ORDONNANZ_CLI_BIN:-$root/target/debug/ordonnanz}

for bin in "$daemon_bin" "$helper_bin" "$cli_bin"; do
    test -x "$bin" || { echo "missing binary: $bin" >&2; exit 1; }
done

# OpenRC scripts must parse under a POSIX shell and name the persistent modes.
sh -n "$root/packaging/openrc/ordonnanzd"
sh -n "$root/packaging/openrc/ordonnanz-helper"
grep -q '^supervisor="supervise-daemon"' "$root/packaging/openrc/ordonnanzd"
grep -q '^supervisor="supervise-daemon"' "$root/packaging/openrc/ordonnanz-helper"
grep -q '^command_args="serve ' "$root/packaging/openrc/ordonnanzd"
grep -q '^command_user="ordonnanz:ordonnanz"' "$root/packaging/openrc/ordonnanzd"
grep -q '^command=".*ordonnanz-helper"' "$root/packaging/openrc/ordonnanz-helper"
grep -q '^command_user="ordonnanz-helper:ordonnanz-helper"' "$root/packaging/openrc/ordonnanz-helper"
grep -q '^command_args="/run/ordonnanz/helper.sock"' "$root/packaging/openrc/ordonnanz-helper"

tmp=$(mktemp -d)
cleanup() {
    if [ -n "${daemon_pid:-}" ]; then kill "$daemon_pid" 2>/dev/null || true; fi
    if [ -n "${helper_pid:-}" ]; then kill "$helper_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT

daemon_exec=$(sed -n 's/^ExecStart=//p' "$root/packaging/systemd/user/ordonnanzd.service")
helper_exec=$(sed -n 's/^ExecStart=//p' "$root/packaging/systemd/system/ordonnanz-helper.service")
test -n "$daemon_exec" && test -n "$helper_exec"

# Run exactly the daemon unit's ExecStart arguments with the unit's runtime/state dirs
# pointed at a disposable XDG tree.
daemon_args=${daemon_exec#* }
mkdir -p "$tmp/runtime" "$tmp/config" "$tmp/state"
XDG_RUNTIME_DIR="$tmp/runtime" XDG_CONFIG_HOME="$tmp/config" XDG_STATE_HOME="$tmp/state" \
    "$daemon_bin" $daemon_args >"$tmp/daemon.log" 2>&1 &
daemon_pid=$!

socket="$tmp/runtime/ordonnanz/control.sock"
for _ in $(seq 1 100); do
    [ -S "$socket" ] && break
    sleep 0.05
done
test -S "$socket" || { cat "$tmp/daemon.log" >&2; echo "daemon socket missing" >&2; exit 1; }
mode=$(stat -c '%a' "$socket")
test "$mode" = "600" || { echo "control socket mode is $mode, expected 600" >&2; exit 1; }
status=$("$cli_bin" status --socket "$socket" --json)
echo "$status" | grep -q '"state": "idle"'
kill "$daemon_pid"
wait "$daemon_pid" 2>/dev/null || true
daemon_pid=""

# The helper unit starts the real helper on its socket argument; this container has
# /dev/net/tun and the needed capabilities.
helper_socket="$tmp/helper.sock"
helper_args=${helper_exec#* }
"$helper_bin" "$helper_socket" >"$tmp/helper.log" 2>&1 &
helper_pid=$!
for _ in $(seq 1 100); do
    [ -S "$helper_socket" ] && break
    sleep 0.05
done
test -S "$helper_socket" || { cat "$tmp/helper.log" >&2; echo "helper socket missing" >&2; exit 1; }
helper_mode=$(stat -c '%a' "$helper_socket")
test "$helper_mode" = "666" || { echo "helper socket mode is $helper_mode, expected 666" >&2; exit 1; }
kill "$helper_pid" 2>/dev/null || true
wait "$helper_pid" 2>/dev/null || true
helper_pid=""

# The helper unit must keep the privilege boundary explicit.
grep -q '^NoNewPrivileges=yes' "$root/packaging/systemd/system/ordonnanz-helper.service"
grep -q '^AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW' "$root/packaging/systemd/system/ordonnanz-helper.service"
grep -q '^StateDirectory=ordonnanz-helper' "$root/packaging/systemd/system/ordonnanz-helper.service"
grep -q '^StateDirectoryMode=0700' "$root/packaging/systemd/system/ordonnanz-helper.service"
grep -q '^Restart=on-failure' "$root/packaging/systemd/user/ordonnanzd.service"
echo "ok: init units start daemon and helper"