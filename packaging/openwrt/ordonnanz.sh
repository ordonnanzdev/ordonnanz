#!/bin/sh
# OpenWrt netifd protocol handler for ordonnanz (installed as /lib/netifd/proto/ordonnanz.sh).
#
# netifd owns the interface vocabulary (peerdns/defaultroute/metric); the handler starts the
# privilege-split helper and persistent daemon through procd and activates the requested
# profile over the daemon control socket. DNS is handed to the system resolver via peerdns;
# this script never edits /etc/resolv.conf.

[ -n "$INCLUDE_ONLY" ] || {
    . /lib/functions.sh
    . ../netifd-proto.sh
    init_proto "$@"
}

PROTO_DEFAULT_OPTIONS="peerdns defaultroute metric"

proto_ordonnanz_init_config() {
    no_device=1
    available=1
    proto_config_add_string "profile"
    proto_config_add_string "profiles_dir"
    proto_config_add_string "state_dir"
    proto_config_add_string "control_socket"
    proto_config_add_string "helper_socket"
    proto_config_add_boolean "peerdns"
    proto_config_add_boolean "defaultroute"
    proto_config_add_int "metric"
}

proto_ordonnanz_setup() {
    local config="$1"
    local profile profiles_dir state_dir control_socket helper_socket peerdns defaultroute metric
    json_get_vars profile profiles_dir state_dir control_socket helper_socket peerdns defaultroute metric
    profiles_dir="${profiles_dir:-/etc/ordonnanz/profiles}"
    state_dir="${state_dir:-/var/lib/ordonnanz}"
    control_socket="${control_socket:-/run/ordonnanz/control.sock}"
    helper_socket="${helper_socket:-/run/ordonnanz/helper.sock}"
    peerdns="${peerdns:-1}"
    defaultroute="${defaultroute:-1}"
    metric="${metric:-1}"

    mkdir -p /run/ordonnanz "$state_dir" "$profiles_dir"
    chmod 0700 /run/ordonnanz "$state_dir" 2>/dev/null || true

    proto_init_update "*" 1
    proto_add_data
    json_add_string "ordennanz" "1"
    json_add_boolean "peerdns" "$peerdns"
    json_add_boolean "defaultroute" "$defaultroute"
    json_add_int "metric" "$metric"
    proto_close_data
    proto_send_update "$config"

    procd_open_instance "helper-$config"
    procd_set_param command /usr/libexec/ordonnanz-helper "$helper_socket"
    procd_set_param respawn
    procd_close_instance

    procd_open_instance "daemon-$config"
    procd_set_param command /usr/bin/ordonnanzd serve --socket "$control_socket" --profiles-dir "$profiles_dir" --state-dir "$state_dir"
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance

    if [ -n "$profile" ]; then
        local waited=0
        while [ ! -S "$control_socket" ] && [ "$waited" -lt 50 ]; do
            sleep 0.1
            waited=$((waited + 1))
        done
        if [ ! -S "$control_socket" ]; then
            proto_notify_error "$config" "CONTROL_SOCKET_MISSING"
            return 1
        fi
        if ! /usr/bin/ordonnanz up "$profile" --socket "$control_socket" --json >/dev/null; then
            proto_notify_error "$config" "PROFILE_UP_FAILED"
            return 1
        fi
    fi
    return 0
}

proto_ordonnanz_teardown() {
    local config="$1"
    local control_socket
    json_get_vars control_socket
    control_socket="${control_socket:-/run/ordonnanz/control.sock}"
    /usr/bin/ordonnanz down --socket "$control_socket" --json >/dev/null 2>&1 || true
    procd_kill "daemon-$config"
    procd_kill "helper-$config"
    proto_init_update "*" 0
    proto_send_update "$config"
}
