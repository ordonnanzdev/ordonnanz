//! Route and firewall application through `ip` and `nft`.
//!
//! The helper owns four things on Linux: the TUN descriptor, the routing table, firewall
//! rules and DNS capture. This module applies routes and rulesets; it never decides policy.
//!
//! Why the command line rather than raw netlink: see ADR-0008. The short version is that a
//! v1 helper should fail with a message a human can read and reproduce, and `ip`/`nft` are
//! exactly that. The seam is a type, so a netlink backend can replace it without touching
//! the helper's message handling.

use std::ffi::{CString, OsStr};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::process::{Command, Stdio};

use ordonnanz_client_core::platform::Family;

/// The name of the nftables table this product owns.
pub const TABLE: &str = "ordonnanz";

// Independent of the routes and firewall owned by an individual TUN session.
const KILL_SWITCH_TABLE: &str = "ordonnanz_kill_switch";

/// Routing table that carries the tunnel's split default routes.
pub const ROUTE_TABLE: u32 = 4242;
/// Firewall mark that keeps transport sockets on the physical routing table.
pub const TRANSPORT_MARK: u32 = 4242;
/// Priority of the fwmark rule that looks up the physical `main` table.
pub const FWMARK_PRIORITY: u32 = 100;
/// Priority of per-destination direct-bypass rules that look up the physical `main` table.
pub const DIRECT_RULE_PRIORITY: u32 = 90;
/// Priority of the rule that sends all other traffic to the tunnel table.
pub const TABLE_PRIORITY: u32 = 200;

/// Applies routes and firewall state on Linux.
#[derive(Debug, Default)]
pub struct LinuxNetwork;

impl LinuxNetwork {
    /// Build the seam.
    pub fn new() -> Self {
        Self
    }

    /// Add an address to an interface, in CIDR form.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure with its message, for example when the address already
    /// exists or the interface is unknown.
    pub fn add_address(&self, interface: &str, cidr: &str) -> io::Result<()> {
        run("ip", &["address", "add", cidr, "dev", interface])
    }

    /// Remove an address from an interface.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the address is not assigned.
    pub fn remove_address(&self, interface: &str, cidr: &str) -> io::Result<()> {
        run("ip", &["address", "del", cidr, "dev", interface])
    }

    /// Point the default route of one family at the interface.
    ///
    /// A metric keeps this route distinct from the one the physical interface already owns,
    /// which is what makes the change reversible: removing it cannot delete the host's only
    /// way out.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the interface has no usable address of that family, or
    /// when a route with the same metric already exists.
    pub fn add_default_route(
        &self,
        interface: &str,
        family: Family,
        metric: Option<u32>,
    ) -> io::Result<()> {
        run(
            "ip",
            &default_route_arguments("add", interface, family, metric),
        )
    }

    /// Remove the default route of one family from the interface.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when no such route exists.
    pub fn remove_default_route(
        &self,
        interface: &str,
        family: Family,
        metric: Option<u32>,
    ) -> io::Result<()> {
        run(
            "ip",
            &default_route_arguments("del", interface, family, metric),
        )
    }

    /// Add a route to one destination, with an optional gateway and an explicit metric.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the destination is invalid or the route exists.
    pub fn add_route(
        &self,
        destination: &str,
        gateway: Option<&str>,
        interface: &str,
        metric: u32,
    ) -> io::Result<()> {
        let mut arguments = vec![
            "route".to_string(),
            "add".to_string(),
            destination.to_string(),
        ];
        if let Some(gateway) = gateway {
            arguments.push("via".to_string());
            arguments.push(gateway.to_string());
        }
        arguments.push("dev".to_string());
        arguments.push(interface.to_string());
        arguments.push("metric".to_string());
        arguments.push(metric.to_string());
        run("ip", &arguments)
    }

    /// Remove a route to one destination.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when no such route exists.
    pub fn remove_route(&self, destination: &str) -> io::Result<()> {
        run(
            "ip",
            &[
                "route".to_string(),
                "del".to_string(),
                destination.to_string(),
            ],
        )
    }

    /// Add a route to one destination in an explicit routing table.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the destination is invalid or the route exists.
    pub fn add_table_route(
        &self,
        destination: &str,
        gateway: Option<&str>,
        interface: &str,
        metric: u32,
        table: u32,
    ) -> io::Result<()> {
        let mut arguments = vec![
            "route".to_string(),
            "add".to_string(),
            destination.to_string(),
        ];
        if let Some(gateway) = gateway {
            arguments.push("via".to_string());
            arguments.push(gateway.to_string());
        }
        arguments.push("dev".to_string());
        arguments.push(interface.to_string());
        arguments.push("metric".to_string());
        arguments.push(metric.to_string());
        arguments.push("table".to_string());
        arguments.push(table.to_string());
        run("ip", &arguments)
    }

    /// Remove a route for one destination from an explicit routing table.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when no such route exists.
    pub fn remove_table_route(&self, destination: &str, table: u32) -> io::Result<()> {
        run(
            "ip",
            &[
                "route".to_string(),
                "del".to_string(),
                destination.to_string(),
                "table".to_string(),
                table.to_string(),
            ],
        )
    }

    /// Add a per-destination policy rule that keeps a direct-bypass destination on the
    /// physical `main` table instead of the tunnel table.
    ///
    /// The daemon cannot set `SO_MARK` without privilege, so a direct flow asks the helper
    /// for this rule before dialing its physical-interface-bound socket.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the rule cannot be installed.
    pub fn add_direct_policy_rule(&self, ip: IpAddr) -> io::Result<()> {
        let _ = self.remove_direct_policy_rule(ip);
        run("ip", &direct_policy_rule_args("add", ip))
    }

    /// Remove one direct-bypass policy rule. Missing rules are ignored.
    pub fn remove_direct_policy_rule(&self, ip: IpAddr) -> io::Result<()> {
        match run("ip", &direct_policy_rule_args("del", ip)) {
            Ok(()) => Ok(()),
            Err(error) if is_missing_resource_error(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Read the routes in an explicit routing table.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the table cannot be read.
    pub fn show_table(&self, table: u32) -> io::Result<String> {
        let output = Command::new("ip")
            .args(["route", "show", "table", &table.to_string()])
            .output()?;
        if !output.status.success() {
            return Err(failure("ip", &["route", "show", "table"], &output));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// Read the policy routing rules.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the rules cannot be read.
    pub fn show_rules(&self) -> io::Result<String> {
        let output = Command::new("ip").args(["rule", "show"]).output()?;
        if !output.status.success() {
            return Err(failure("ip", &["rule", "show"], &output));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Install the policy rules that separate marked transport traffic from the tunnel.
    ///
    /// The marked rule looks up the host's physical `main` table and the catch-all rule
    /// uses the tunnel table, so a socket marked with `TRANSPORT_MARK` never re-enters the
    /// tunnel. If the second rule cannot be installed the first is removed again.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when either rule cannot be installed.
    pub fn add_policy_rules(&self, mark: u32, table: u32) -> io::Result<()> {
        let mark_text = mark.to_string();
        let first = [
            "rule",
            "add",
            "priority",
            &FWMARK_PRIORITY.to_string(),
            "fwmark",
            &mark_text,
            "lookup",
            "main",
        ];
        run("ip", &first)?;
        let second = [
            "rule",
            "add",
            "priority",
            &TABLE_PRIORITY.to_string(),
            "lookup",
            &table.to_string(),
        ];
        if let Err(error) = run("ip", &second) {
            let _ = run(
                "ip",
                &["rule", "del", "priority", &FWMARK_PRIORITY.to_string()],
            );
            return Err(error);
        }
        Ok(())
    }

    /// Remove the policy rules installed by [`LinuxNetwork::add_policy_rules`].
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure for a real removal error; absent rules complete cleanup.
    pub fn remove_policy_rules(&self, _mark: u32, _table: u32) -> io::Result<()> {
        let mut errors = Vec::new();
        for priority in [FWMARK_PRIORITY, TABLE_PRIORITY] {
            let priority = priority.to_string();
            if let Err(error) = run("ip", &["rule", "del", "priority", &priority]) {
                if !is_missing_resource_error(&error) {
                    errors.push(error.to_string());
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    }

    /// Read the routes installed for one destination, or `None` when there are none.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the table cannot be read.
    pub fn show_route(&self, destination: &str) -> io::Result<Option<String>> {
        let output = Command::new("ip")
            .args(["route", "show", destination])
            .output()?;
        if !output.status.success() {
            return Err(failure("ip", &["route", "show", destination], &output));
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(text))
        }
    }

    /// Read the default route of one family, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the routing table cannot be read.
    pub fn default_route(&self, family: Family) -> io::Result<Option<String>> {
        let output = Command::new("ip")
            .args([family_flag(family), "route", "show", "default"])
            .output()?;
        if !output.status.success() {
            return Err(failure("ip", &["route", "show", "default"], &output));
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(text))
        }
    }

    /// Install a ruleset from `nft -f`.
    ///
    /// # Errors
    ///
    /// Returns the `nft` failure with its message.
    pub fn apply_ruleset(&self, ruleset: &str) -> io::Result<()> {
        run_with_stdin("nft", &["-f", "-"], ruleset)
    }

    /// Atomically replace only the table this product owns.
    ///
    /// # Errors
    ///
    /// Returns the nftables error. An unsuccessful transaction preserves the old table.
    pub fn replace_ruleset(&self, ruleset: &str) -> io::Result<()> {
        self.apply_ruleset(&format!(
            "add table inet {TABLE}\ndelete table inet {TABLE}\n{ruleset}"
        ))
    }

    /// Atomically install an output block that survives normal TUN teardown.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid interface, an empty or invalid endpoint set, or
    /// a failed nftables transaction. An unsuccessful update preserves the previous block.
    pub fn arm_kill_switch(
        &self,
        interface: &str,
        uid: u32,
        endpoints: &[SocketAddr],
    ) -> io::Result<()> {
        let rules = kill_switch_rules(Some(interface), uid, endpoints, &[])?;
        self.replace_kill_switch(&rules)
    }

    /// Keep the internet block in place without a tunnel.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid resolver or a failed nftables transaction.
    pub fn hold_kill_switch(&self, uid: u32, bootstrap_dns: &[IpAddr]) -> io::Result<()> {
        let rules = kill_switch_rules(None, uid, &[], bootstrap_dns)?;
        self.replace_kill_switch(&rules)
    }

    fn replace_kill_switch(&self, rules: &str) -> io::Result<()> {
        self.apply_ruleset(&format!(
            "add table inet {KILL_SWITCH_TABLE}\ndelete table inet {KILL_SWITCH_TABLE}\n{rules}"
        ))
    }

    /// Remove the persistent firewall block, allowing repeated release requests.
    ///
    /// # Errors
    ///
    /// Returns the nftables error if the transaction fails.
    pub fn release_kill_switch(&self) -> io::Result<()> {
        self.apply_ruleset(&format!(
            "add table inet {KILL_SWITCH_TABLE}\ndelete table inet {KILL_SWITCH_TABLE}\n"
        ))
    }

    /// Delete the table this product owns. Absent table is an error, because a caller that
    /// thinks it removed something should know it did not.
    ///
    /// # Errors
    ///
    /// Returns the `nft` failure when the table does not exist.
    pub fn remove_table(&self) -> io::Result<()> {
        run("nft", &["delete", "table", "inet", TABLE])
    }

    /// Delete the product-owned firewall table when present.
    ///
    /// # Errors
    ///
    /// Returns the `nft` failure except for an already absent table.
    pub fn remove_table_if_present(&self) -> io::Result<()> {
        match self.remove_table() {
            Ok(()) => Ok(()),
            Err(error) if is_missing_resource_error(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Flush every route in one explicit routing table owned by the product.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure when the table cannot be flushed.
    pub fn flush_route_table(&self, table: u32) -> io::Result<()> {
        run(
            "ip",
            &[
                "route".to_string(),
                "flush".to_string(),
                "table".to_string(),
                table.to_string(),
            ],
        )
    }

    /// Remove every per-destination direct-bypass policy rule owned by the product.
    ///
    /// # Errors
    ///
    /// Returns the `ip` failure for a real removal error; an absent rule completes cleanup.
    pub fn remove_direct_policy_rules(&self) -> io::Result<()> {
        let priority = DIRECT_RULE_PRIORITY.to_string();
        for _ in 0..512 {
            match run("ip", &["rule", "del", "priority", &priority]) {
                Ok(()) => {}
                Err(error) if is_missing_resource_error(&error) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other(
            "too many direct policy rules remained to remove",
        ))
    }

    /// Read back the table this product owns, or `None` when it is absent.
    ///
    /// # Errors
    ///
    /// Returns the `nft` failure when the ruleset cannot be listed.
    pub fn read_table(&self) -> io::Result<Option<String>> {
        let output = Command::new("nft")
            .args(["list", "table", "inet", TABLE])
            .output()?;
        if output.status.success() {
            return Ok(Some(String::from_utf8_lossy(&output.stdout).to_string()));
        }
        Ok(None)
    }
}

fn kill_switch_rules(
    interface: Option<&str>,
    uid: u32,
    endpoints: &[SocketAddr],
    bootstrap_dns: &[IpAddr],
) -> io::Result<String> {
    use std::fmt::Write as _;
    if interface.is_some_and(|interface| {
        interface.is_empty()
            || !interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || interface == "lo"
            || endpoints.is_empty()
    }) || bootstrap_dns.len() > 4
        || bootstrap_dns
            .iter()
            .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
        || endpoints.len() > 512
        || endpoints.iter().any(|endpoint| {
            endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast()
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid kill switch interface or endpoints",
        ));
    }

    let mut rules = format!(
        "table inet {KILL_SWITCH_TABLE} {{\n\
         chain output {{\n\
         type filter hook output priority 10; policy drop;\n\
         oifname \"lo\" accept\n\
         ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept\n\
         ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept\n\
         ip6 hoplimit 255 icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept\n"
    );
    if let Some(interface) = interface {
        let _ = writeln!(rules, "oifname \"{interface}\" accept");
    }
    for resolver in bootstrap_dns {
        let family = if resolver.is_ipv4() { "ip" } else { "ip6" };
        let _ = writeln!(
            rules,
            "meta skuid {uid} meta mark {TRANSPORT_MARK} {family} daddr {resolver} udp dport 53 accept"
        );
    }
    for endpoint in endpoints {
        let family = if endpoint.is_ipv4() { "ip" } else { "ip6" };
        let _ = writeln!(
            rules,
            "meta skuid {uid} meta mark {TRANSPORT_MARK} {family} daddr {} meta l4proto {{ tcp, udp }} th dport {} accept",
            endpoint.ip(),
            endpoint.port()
        );
    }
    let _ = writeln!(
        rules,
        "}}\nchain forward {{\ntype filter hook forward priority 10; policy drop;"
    );
    if let Some(interface) = interface {
        let _ = writeln!(rules, "oifname \"{interface}\" accept");
    }
    let _ = writeln!(rules, "}}\n}}");
    Ok(rules)
}

/// Build the `ip rule` arguments for one direct-bypass destination.
#[must_use]
pub fn direct_policy_rule_args(action: &str, ip: IpAddr) -> Vec<String> {
    let family = match ip {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    };
    vec![
        family.to_string(),
        "rule".to_string(),
        action.to_string(),
        "to".to_string(),
        ip.to_string(),
        "priority".to_string(),
        DIRECT_RULE_PRIORITY.to_string(),
        "lookup".to_string(),
        "main".to_string(),
    ]
}

/// Parse the physical default-route interface from `ip route show default` output.
#[must_use]
pub fn parse_default_route_interface(output: &str) -> Option<String> {
    for line in output.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.first().copied() != Some("default") {
            continue;
        }
        let index = columns.iter().position(|column| *column == "dev")?;
        let interface = columns.get(index + 1).copied()?;
        if interface != "lo" {
            return Some(interface.to_string());
        }
    }
    None
}

/// Detect the current IPv4 default-route interface from the main routing table.
///
/// # Errors
///
/// Returns an I/O error when `ip` fails or reports no physical default interface.
pub fn default_route_interface() -> io::Result<String> {
    let table = LinuxNetwork::new()
        .default_route(Family::V4)?
        .unwrap_or_default();
    parse_default_route_interface(&table).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "ip route show default did not name a physical interface",
        )
    })
}

/// Bind a direct-bypass socket to its physical interface (`SO_BINDTODEVICE`).
///
/// # Errors
///
/// Returns an I/O error for an invalid interface name or failed `setsockopt`.
pub fn bind_socket_to_interface(fd: RawFd, interface: &str, _ipv6: bool) -> io::Result<()> {
    let name = CString::new(interface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name has a NUL"))?;
    // SAFETY: `fd` is an open socket descriptor and `name` is a valid NUL-terminated
    // interface name for the duration of the call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The guard table the engine installs before it touches a route.
///
/// The chain has no hook yet: which hook, which policy and which exemptions depend on the
/// tunnel's plan and are installed by the engine through [`LinuxNetwork::apply_ruleset`].
#[must_use]
pub fn guard_table() -> String {
    format!("table inet {TABLE} {{\n  chain guard {{\n    counter\n  }}\n}}\n")
}

fn default_route_arguments(
    action: &str,
    interface: &str,
    family: Family,
    metric: Option<u32>,
) -> Vec<String> {
    let mut arguments = vec![
        family_flag(family).to_string(),
        "route".to_string(),
        action.to_string(),
        "default".to_string(),
        "dev".to_string(),
        interface.to_string(),
    ];
    if let Some(metric) = metric {
        arguments.push("metric".to_string());
        arguments.push(metric.to_string());
    }
    arguments
}

fn family_flag(family: Family) -> &'static str {
    match family {
        Family::V4 => "-4",
        Family::V6 => "-6",
    }
}

fn is_missing_resource_error(error: &io::Error) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    text.contains("no such file or directory")
        || text.contains("no such process")
        || text.contains("cannot find device")
}

fn run<S: AsRef<OsStr>>(program: &str, arguments: &[S]) -> io::Result<()> {
    let output = Command::new(program).args(arguments).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(failure(program, arguments, &output))
}

fn run_with_stdin(program: &str, arguments: &[&str], input: &str) -> io::Result<()> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("child stdin is unavailable"))?;
    stdin.write_all(input.as_bytes())?;
    drop(stdin);

    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(failure(program, arguments, &output))
}

fn failure<S: AsRef<OsStr>>(
    program: &str,
    arguments: &[S],
    output: &std::process::Output,
) -> io::Error {
    let rendered: Vec<String> = arguments
        .iter()
        .map(|argument| argument.as_ref().to_string_lossy().into_owned())
        .collect();
    let stderr = String::from_utf8_lossy(&output.stderr);
    io::Error::other(format!(
        "{program} {} failed: {}",
        rendered.join(" "),
        stderr.trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_client_core::tun::TunDevice;

    fn interface() -> String {
        // Distinct from the TUN test's name so parallel binaries never collide.
        format!("ordnzn{}", std::process::id() % 10_000)
    }

    #[test]
    fn missing_resource_errors_are_ignored_for_cleanup_only() {
        for text in [
            "Error: Could not process rule: No such file or directory",
            "RTNETLINK answers: No such process",
            "Cannot find device \"ordnzt0\"",
        ] {
            assert!(is_missing_resource_error(&io::Error::other(text)), "{text}");
        }
        assert!(!is_missing_resource_error(&io::Error::other(
            "Operation not permitted"
        )));
    }

    #[test]
    fn the_guard_table_names_itself() {
        let ruleset = guard_table();
        assert!(ruleset.contains("table inet ordonnanz"));
        assert!(ruleset.contains("chain guard"));
    }

    #[test]
    fn default_route_parser_reads_dev_from_ip_output() {
        let output = "default via 172.17.0.1 dev eth0 proto dhcp src 172.17.0.2 metric 100\n";
        assert_eq!(
            parse_default_route_interface(output).as_deref(),
            Some("eth0")
        );
        assert_eq!(
            parse_default_route_interface("default dev lo scope link\n").as_deref(),
            None
        );
        assert_eq!(parse_default_route_interface("10.0.0.0/8 dev eth0\n"), None);
    }

    #[test]
    fn direct_policy_rule_arguments_use_family_and_main_table() {
        let v4: IpAddr = "203.0.113.10".parse().expect("v4");
        assert_eq!(
            direct_policy_rule_args("add", v4),
            vec![
                "-4",
                "rule",
                "add",
                "to",
                "203.0.113.10",
                "priority",
                "90",
                "lookup",
                "main"
            ]
        );
        let v6: IpAddr = "2001:db8::10".parse().expect("v6");
        assert_eq!(
            direct_policy_rule_args("del", v6),
            vec![
                "-6",
                "rule",
                "del",
                "to",
                "2001:db8::10",
                "priority",
                "90",
                "lookup",
                "main"
            ]
        );
    }

    #[test]
    fn direct_socket_binding_rejects_nul_and_binds_loopback() {
        use std::os::fd::AsRawFd as _;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp socket");
        assert!(
            bind_socket_to_interface(socket.as_raw_fd(), "lo", false).is_ok(),
            "loopback binding should be accepted"
        );
        let error = bind_socket_to_interface(socket.as_raw_fd(), "bad\0name", false)
            .expect_err("NUL interface name must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and the ip/nft binaries; run inside the Linux container"]
    fn addresses_and_routes_are_applied_and_removed() {
        let name = interface();
        let device = crate::linux::tun::LinuxTun::create(&name, 1420).expect("creates the tun");
        let network = LinuxNetwork::new();

        network
            .add_address(device.name(), "172.19.0.1/30")
            .expect("assigns the tunnel address");
        network
            .add_default_route(device.name(), Family::V4, Some(4242))
            .expect("adds the default route");

        let route = network
            .default_route(Family::V4)
            .expect("reads the table")
            .expect("a default route exists");
        assert!(route.contains(device.name()), "route: {route}");

        network
            .remove_default_route(device.name(), Family::V4, Some(4242))
            .expect("removes the route");
        // The container keeps its own default route through eth0; ours must be gone.
        let remaining = network.default_route(Family::V4).expect("reads the table");
        assert!(
            remaining
                .as_deref()
                .is_none_or(|route| !route.contains(device.name())),
            "our default route is gone, remaining: {remaining:?}"
        );

        network
            .remove_address(device.name(), "172.19.0.1/30")
            .expect("removes the address");
        drop(device);
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run inside the Linux container"]
    fn the_firewall_table_is_installed_read_back_and_removed() {
        let network = LinuxNetwork::new();
        let _ = network.remove_table();

        network
            .apply_ruleset(&guard_table())
            .expect("installs the guard table");
        let table = network
            .read_table()
            .expect("reads the ruleset")
            .expect("the table exists");
        assert!(table.contains("chain guard"), "table: {table}");

        network.remove_table().expect("removes the table");
        assert!(
            network.read_table().expect("reads the ruleset").is_none(),
            "the table is gone"
        );
    }
}
