//! Explicit removal of one interface-scoped IPv6 tunnel default on macOS.
//!
//! The administrator action has a fixed destination and family. It rechecks the
//! selected gateway and interface after authorization before changing system state.

use std::net::Ipv6Addr;
use std::process::{Command, Stdio};

const REMOVE_SCOPED_DEFAULT: &str = r#"
set -eu
interface=$1
gateway=$2

matching_route_exists() {
    routes=$(/usr/sbin/netstat -rn -f inet6) || return 2
    printf '%s\n' "$routes" | /usr/bin/awk -v dev="$interface" -v gw="$gateway" '
        $1 == "default" && $2 == gw && $3 ~ /I/ && $4 == dev { matches++ }
        END { exit(matches == 1 ? 0 : (matches ? 2 : 1)) }'
}

if ! matching_route_exists; then
    echo ORDONNANZ_ROUTE_CHANGED >&2
    exit 1
fi

if ! /sbin/route -n delete -inet6 -ifscope "$interface" default "$gateway" >/dev/null 2>&1; then
    echo ORDONNANZ_ROUTE_REMOVE_FAILED >&2
    exit 1
fi

if matching_route_exists; then
    echo ORDONNANZ_ROUTE_STILL_PRESENT >&2
    exit 1
else
    result=$?
    if [ "$result" -ne 1 ]; then
        echo ORDONNANZ_ROUTE_VERIFY_FAILED >&2
        exit 1
    fi
fi
"#;

const AUTHORIZE_ROUTE_REMOVAL: &str = r#"
on run argv
    do shell script ("/bin/sh -c " & quoted form of (item 1 of argv) & " ordonnanz-route " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv)) with administrator privileges
end run
"#;

fn valid_scoped_gateway(interface: &str, gateway: &str) -> bool {
    let Some(index) = interface.strip_prefix("utun") else {
        return false;
    };
    if index.is_empty()
        || !index.bytes().all(|byte| byte.is_ascii_digit())
        || index.parse::<u32>().is_err()
    {
        return false;
    }
    let Some((address, zone)) = gateway.split_once('%') else {
        return false;
    };
    zone == interface
        && address
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| ip.is_unicast_link_local())
}

/// Remove the exact IPv6 default selected in the route table, after macOS authorization.
pub(crate) fn remove_scoped_default(interface: &str, gateway: &str) -> Result<(), &'static str> {
    if !valid_scoped_gateway(interface, gateway) {
        return Err("Select a scoped IPv6 tunnel default from the refreshed route table.");
    }
    let output = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            AUTHORIZE_ROUTE_REMOVAL,
            REMOVE_SCOPED_DEFAULT,
            interface,
            gateway,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "Could not open macOS administrator authorization.")?;
    if output.status.success() {
        return Ok(());
    }

    let detail = String::from_utf8_lossy(&output.stderr);
    if detail.contains("ORDONNANZ_ROUTE_CHANGED") {
        Err("The selected route changed or disappeared. Refresh the route table first.")
    } else if detail.contains("ORDONNANZ_ROUTE_STILL_PRESENT") {
        Err(
            "The route is still present or was recreated. Disconnect the VPN that manages it and refresh.",
        )
    } else if detail.contains("ORDONNANZ_ROUTE_VERIFY_FAILED") {
        Err("macOS could not verify the removal. Refresh the route table before trying again.")
    } else if detail.contains("ORDONNANZ_ROUTE_REMOVE_FAILED") {
        Err("macOS could not remove the selected route. Refresh the route table.")
    } else {
        Err("Administrator authorization was cancelled or declined.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_numeric_utun_with_its_own_link_local_gateway() {
        assert!(valid_scoped_gateway("utun4", "fe80::1%utun4"));
        for (interface, gateway) in [
            ("en0", "fe80::1%en0"),
            ("utun-1", "fe80::1%utun-1"),
            ("utun4; id", "fe80::1%utun4; id"),
            ("utun4", "fe80::1%utun5"),
            ("utun4", "fe80::1"),
            ("utun4", "2001:db8::1%utun4"),
        ] {
            assert!(!valid_scoped_gateway(interface, gateway));
        }
    }

    #[test]
    fn privileged_script_checks_the_exact_route_before_and_after_removal() {
        let sandbox = tempfile::tempdir().expect("temporary route fixture");
        let routes = sandbox.path().join("routes");
        let calls = sandbox.path().join("calls");
        let netstat = sandbox.path().join("netstat");
        let route = sandbox.path().join("route");
        std::fs::write(&netstat, "/bin/cat \"$ROUTES\"").expect("fake netstat");
        std::fs::write(
            &route,
            "printf '%s\\n' \"$*\" >> \"$CALLS\"; /usr/bin/sed -i '' '/utun4$/d' \"$ROUTES\"",
        )
        .expect("fake route");
        let script = REMOVE_SCOPED_DEFAULT
            .replace("/usr/sbin/netstat", "/bin/sh \"$NETSTAT\"")
            .replace("/sbin/route", "/bin/sh \"$ROUTE\"");
        let run = || {
            Command::new("/bin/sh")
                .args(["-c", &script, "test", "utun4", "fe80::1%utun4"])
                .env("ROUTES", &routes)
                .env("CALLS", &calls)
                .env("NETSTAT", &netstat)
                .env("ROUTE", &route)
                .output()
                .expect("test shell")
        };
        let other = "default fe80::1%utun5 UGcIg utun5\n";
        for route_line in [
            "default fe80::1%utun4 UGcG utun4\n",
            "default fe80::2%utun4 UGcIg utun4\n",
        ] {
            std::fs::write(&routes, format!("{other}{route_line}")).expect("stale route fixture");
            assert!(!run().status.success());
            assert!(
                !calls.exists(),
                "stale or unscoped route was passed to delete"
            );
        }
        std::fs::write(
            &routes,
            format!("{other}default fe80::1%utun4 UGcIg utun4\n"),
        )
        .expect("scoped route fixture");
        let result = run();
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(
            std::fs::read_to_string(&routes).expect("other route"),
            other
        );
        assert_eq!(
            std::fs::read_to_string(calls).expect("command"),
            "-n delete -inet6 -ifscope utun4 default fe80::1%utun4\n"
        );
    }
}
