#!/usr/bin/env bash
# OpenWrt static + simulated proto-handler checks (netifd options, procd supervision,
# teardown path and packaging contract). Runs without OpenWrt hardware by sourcing a
# path-rewritten copy of the handler against small shell stubs.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"

sh -n packaging/openwrt/ordonnanz.sh
sh -n packaging/openwrt/ordonnanz.init
grep -q 'PROTO_DEFAULT_OPTIONS="peerdns defaultroute metric"' packaging/openwrt/ordonnanz.sh
grep -q 'proto_ordonnanz_init_config()' packaging/openwrt/ordonnanz.sh
grep -q 'proto_ordonnanz_setup()' packaging/openwrt/ordonnanz.sh
grep -q 'proto_ordonnanz_teardown()' packaging/openwrt/ordonnanz.sh
grep -q 'USE_PROCD=1' packaging/openwrt/ordonnanz.init
grep -q 'procd_set_param respawn' packaging/openwrt/ordonnanz.init
grep -q 'lib/netifd/proto/ordonnanz.sh' packaging/openwrt/Makefile
grep -q 'firewall4' packaging/openwrt/Makefile
grep -q 'kmod-tun' packaging/openwrt/Makefile
! grep -q '>/etc/resolv.conf' packaging/openwrt/ordonnanz.sh
! grep -q 'tee /etc/resolv.conf' packaging/openwrt/ordonnanz.sh

tmp=$(mktemp -d)
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
log="$tmp/calls.log"
bin="$tmp/bin"
run="$tmp/run"
mkdir -p "$tmp/lib" "$bin" "$run"
: > "$log"

cat > "$tmp/lib/functions.sh" <<'STUB'
init_proto() { :; }
STUB

cat > "$tmp/lib/netifd-proto.sh" <<'STUB'
proto_config_add_string() { echo "string $1" >> "$STUB_LOG"; }
proto_config_add_boolean() { echo "boolean $1" >> "$STUB_LOG"; }
proto_config_add_int() { echo "int $1" >> "$STUB_LOG"; }
json_get_vars() {
    for name in "$@"; do
        eval "$name=\"\${TEST_$name:-}\""
    done
}
proto_init_update() { echo "update $*" >> "$STUB_LOG"; }
proto_add_data() { :; }
json_add_string() { echo "data $1=$2" >> "$STUB_LOG"; }
json_add_boolean() { echo "data $1=$2" >> "$STUB_LOG"; }
json_add_int() { echo "data $1=$2" >> "$STUB_LOG"; }
proto_close_data() { :; }
proto_send_update() { echo "send_update $1" >> "$STUB_LOG"; }
proto_notify_error() { echo "error $*" >> "$STUB_LOG"; }
procd_open_instance() { echo "procd_open $1" >> "$STUB_LOG"; }
procd_set_param() { echo "procd_param $*" >> "$STUB_LOG"; }
procd_close_instance() { echo "procd_close" >> "$STUB_LOG"; }
procd_kill() { echo "procd_kill $1" >> "$STUB_LOG"; }
STUB

cat > "$bin/ordonnanz" <<'STUB'
#!/bin/sh
echo "cli $*" >> "$STUB_LOG"
exit 0
STUB
chmod +x "$bin/ordonnanz"

sed -e "s#\. /lib/functions.sh#. $tmp/lib/functions.sh#" \
    -e "s#\. ../netifd-proto.sh#. $tmp/lib/netifd-proto.sh#" \
    -e "s#/usr/bin/ordonnanzd#$bin/ordonnanzd#g" \
    -e "s#/usr/libexec/ordonnanz-helper#$bin/ordonnanz-helper#g" \
    -e "s#/usr/bin/ordonnanz#$bin/ordonnanz#g" \
    -e "s#/run/ordonnanz#$run#g" \
    packaging/openwrt/ordonnanz.sh > "$tmp/proto.sh"

STUB_LOG="$log" TEST_profile="" TEST_profiles_dir="$tmp/profiles" \
TEST_state_dir="$tmp/state" TEST_control_socket="$run/control.sock" \
TEST_helper_socket="$run/helper.sock" TEST_peerdns=1 TEST_defaultroute=1 TEST_metric=1 \
sh -c '
    . "$0"
    proto_ordonnanz_init_config
    proto_ordonnanz_setup eth0
    proto_ordonnanz_teardown eth0
' "$tmp/proto.sh"

grep -q 'string profile' "$log"
grep -q 'boolean peerdns' "$log"
grep -q 'boolean defaultroute' "$log"
grep -q 'int metric' "$log"
grep -q 'update \* 1' "$log"
grep -q 'data peerdns=1' "$log"
grep -q 'data defaultroute=1' "$log"
grep -q 'data metric=1' "$log"
grep -q 'send_update eth0' "$log"
grep -q "procd_open helper-eth0" "$log"
grep -q "ordonnanz-helper" "$log"
grep -q "procd_open daemon-eth0" "$log"
grep -q "ordonnanzd serve --socket" "$log"
grep -q "procd_param respawn" "$log"
grep -q "cli down --socket" "$log"
grep -q "procd_kill daemon-eth0" "$log"
grep -q "procd_kill helper-eth0" "$log"
grep -q 'update \* 0' "$log"
test -d "$tmp/state"
test -d "$tmp/profiles"

echo "ok: OpenWrt proto/procd packaging contract verified"
