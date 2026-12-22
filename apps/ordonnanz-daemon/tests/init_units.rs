//! Static checks on the shipped systemd and OpenRC units (`X-06`).

const DAEMON_UNIT: &str = include_str!("../../../packaging/systemd/user/ordonnanzd.service");
const HELPER_UNIT: &str =
    include_str!("../../../packaging/systemd/system/ordonnanz-helper.service");
const DAEMON_OPENRC: &str = include_str!("../../../packaging/openrc/ordonnanzd");
const HELPER_OPENRC: &str = include_str!("../../../packaging/openrc/ordonnanz-helper");

#[test]
fn systemd_units_supervise_with_correct_privilege_boundaries() {
    assert!(DAEMON_UNIT.contains("Type=simple"));
    assert!(DAEMON_UNIT.contains("ExecStart=/usr/bin/ordonnanzd serve"));
    assert!(DAEMON_UNIT.contains("Restart=on-failure"));
    assert!(DAEMON_UNIT.contains("RestartSec=2s"));
    assert!(DAEMON_UNIT.contains("RuntimeDirectory=ordonnanz"));
    assert!(DAEMON_UNIT.contains("RuntimeDirectoryMode=0700"));
    assert!(DAEMON_UNIT.contains("WantedBy=default.target"));

    assert!(HELPER_UNIT.contains("Type=simple"));
    assert!(
        HELPER_UNIT.contains("ExecStart=/usr/libexec/ordonnanz-helper /run/ordonnanz/helper.sock")
    );
    assert!(HELPER_UNIT.contains("User=ordonnanz-helper"));
    assert!(HELPER_UNIT.contains("Group=ordonnanz-helper"));
    assert!(HELPER_UNIT.contains("AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW"));
    assert!(HELPER_UNIT.contains("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW"));
    assert!(HELPER_UNIT.contains("NoNewPrivileges=yes"));
    assert!(HELPER_UNIT.contains("ProtectSystem=strict"));
    assert!(HELPER_UNIT.contains("PrivateDevices=no"));
    assert!(HELPER_UNIT.contains("RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6"));
    assert!(HELPER_UNIT.contains("Restart=on-failure"));
    assert!(HELPER_UNIT.contains("ConditionPathExists=/dev/net/tun"));
    assert!(HELPER_UNIT.contains("RuntimeDirectory=ordonnanz"));
    assert!(HELPER_UNIT.contains("RuntimeDirectoryMode=0755"));
    assert!(HELPER_UNIT.contains("StateDirectory=ordonnanz-helper"));
    assert!(HELPER_UNIT.contains("StateDirectoryMode=0700"));
}

#[test]
fn openrc_scripts_match_the_shared_privilege_and_socket_contract() {
    assert!(DAEMON_OPENRC.contains("supervisor=\"supervise-daemon\""));
    assert!(DAEMON_OPENRC.contains("command=\"/usr/bin/ordonnanzd\""));
    assert!(
        DAEMON_OPENRC.contains("command_args=\"serve --socket /run/ordonnanz/daemon/control.sock")
    );
    assert!(DAEMON_OPENRC.contains("command_user=\"ordonnanz:ordonnanz\""));
    assert!(DAEMON_OPENRC.contains("checkpath --directory"));
    assert!(
        DAEMON_OPENRC.contains("--owner ordonnanz:ordonnanz --mode 0700 /run/ordonnanz/daemon")
    );
    assert!(HELPER_OPENRC.contains("supervisor=\"supervise-daemon\""));
    assert!(HELPER_OPENRC.contains("command=\"/usr/libexec/ordonnanz-helper\""));
    assert!(HELPER_OPENRC.contains("command_args=\"/run/ordonnanz/helper.sock\""));
    assert!(HELPER_OPENRC.contains("command_user=\"ordonnanz-helper:ordonnanz-helper\""));
    assert!(
        HELPER_OPENRC
            .contains("--owner ordonnanz-helper:ordonnanz-helper --mode 0755 /run/ordonnanz")
    );
    assert!(HELPER_OPENRC.contains(
        "--owner ordonnanz-helper:ordonnanz-helper --mode 0700 /var/lib/ordonnanz-helper"
    ));
    assert!(!HELPER_OPENRC.contains("command_background=true"));
    assert!(!DAEMON_OPENRC.contains("command_background=true"));
}
