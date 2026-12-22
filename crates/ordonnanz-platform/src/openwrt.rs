//! OpenWrt platform backend: netifd-compatible route/firewall commands behind the
//! [`Platform`] seam, system-resolver DNS capture policy and packaging constraints.
//!
//! On OpenWrt, netifd owns the interface and `peerdns`/`defaultroute`/`metric` options;
//! the privilege-split helper runs as root under procd. This module provides the command
//! layer (`ip` and nftables via absolute paths) with an injectable runner for tests; it
//! never writes `/etc/resolv.conf` because DNS stays with the system resolver.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

use ordonnanz_client_core::platform::{
    Family, Ipv6Policy, Platform, PlatformError, PlatformState, TunnelPlan,
};

/// Absolute `ip` path on OpenWrt.
pub const IP_COMMAND: &str = "/sbin/ip";
/// Absolute `nft` path on OpenWrt (firewall4/nftables).
pub const NFT_COMMAND: &str = "/usr/sbin/nft";
/// nftables table owned by ordonnanz.
pub const NFT_TABLE: &str = "ordonnanz";
/// Firewall mark used by Linux/OpenWrt transport sockets.
pub const TRANSPORT_MARK: u32 = 4242;

/// Map a program key to its absolute OpenWrt path.
pub fn openwrt_program(program: &str) -> &str {
    match program {
        "ip" => IP_COMMAND,
        "nft" => NFT_COMMAND,
        other => other,
    }
}

/// One OpenWrt command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenWrtCommandCall {
    /// Program key (`ip` or `nft`).
    pub program: String,
    /// Arguments.
    pub args: Vec<String>,
    /// Standard input (nft ruleset), when supplied.
    pub stdin: Option<String>,
}

/// Executes platform commands, injectable for tests.
pub trait CommandRunner: Send + Sync {
    /// Run a command and return stdout on success.
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String>;
}

/// The system command runner using absolute OpenWrt paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
        let executable = openwrt_program(program);
        let mut command = Command::new(executable);
        command.args(args);
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn()?;
        if let Some(input) = stdin {
            if let Some(mut pipe) = child.stdin.take() {
                use std::io::Write as _;
                pipe.write_all(input.as_bytes())?;
            }
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{executable} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn validate_token(value: &str, label: &str) -> io::Result<()> {
    if value.is_empty()
        || value.len() > 128
        || value
            .chars()
            .any(|character| character.is_control() || matches!(character, '"' | '\\' | ' '))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid OpenWrt {label}"),
        ));
    }
    Ok(())
}

/// Build the nftables ruleset for the `ordonnanz` table with loopback, tunnel and permit
/// exceptions to the default-drop output policy.
///
/// # Errors
///
/// Returns an invalid-input error for illegal interface names.
pub fn nft_rules(interface: &str, permits: &[SocketAddr]) -> io::Result<String> {
    validate_token(interface, "interface name")?;
    let mut rules = format!(
        "table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n    oifname \"{interface}\" accept\n    meta mark {TRANSPORT_MARK} accept\n"
    );
    for permit in permits {
        match permit.ip() {
            IpAddr::V4(address) => rules.push_str(&format!(
                "    ip daddr {address} tcp dport {} accept\n",
                permit.port()
            )),
            IpAddr::V6(address) => rules.push_str(&format!(
                "    ip6 daddr {address} tcp dport {} accept\n",
                permit.port()
            )),
        }
    }
    rules.push_str("  }\n}\n");
    Ok(rules)
}

/// Build `ip` arguments for a default route into the tunnel interface.
pub fn default_route_args(
    action: &str,
    family: Family,
    interface: &str,
    metric: u32,
) -> Result<Vec<String>, PlatformError> {
    validate_token(interface, "interface name")
        .map_err(|error| PlatformError::Refused(error.to_string()))?;
    if !matches!(action, "add" | "del") {
        return Err(PlatformError::Refused(format!(
            "unsupported route action `{action}`"
        )));
    }
    let mut args = Vec::new();
    if family == Family::V6 {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        action.to_string(),
        "default".to_string(),
        "dev".to_string(),
        interface.to_string(),
        "metric".to_string(),
        metric.to_string(),
    ]);
    Ok(args)
}

/// Build `ip` arguments for the IPv6 blackhole default route.
pub fn blackhole_route_args(action: &str) -> Result<Vec<String>, PlatformError> {
    let action = match action {
        "add" => "add",
        "del" => "del",
        other => {
            return Err(PlatformError::Refused(format!(
                "unsupported route action `{other}`"
            )));
        }
    };
    Ok(vec![
        "-6".to_string(),
        "route".to_string(),
        action.to_string(),
        "blackhole".to_string(),
        "default".to_string(),
    ])
}

/// Build `ip` arguments for a host route to the server endpoint via the physical link.
pub fn permit_route_args(
    action: &str,
    server: SocketAddr,
    physical: &str,
    metric: u32,
) -> Result<Vec<String>, PlatformError> {
    validate_token(physical, "physical interface")
        .map_err(|error| PlatformError::Refused(error.to_string()))?;
    if !matches!(action, "add" | "del") {
        return Err(PlatformError::Refused(format!(
            "unsupported route action `{action}`"
        )));
    }
    let prefix = format!(
        "{}/{}",
        server.ip(),
        if server.is_ipv4() { 32 } else { 128 }
    );
    let mut args = Vec::new();
    if server.is_ipv6() {
        args.push("-6".to_string());
    }
    args.extend([
        "route".to_string(),
        action.to_string(),
        prefix,
        "dev".to_string(),
        physical.to_string(),
        "metric".to_string(),
        metric.to_string(),
    ]);
    Ok(args)
}

/// Command-backed OpenWrt [`Platform`] implementation.
pub struct OpenWrtPlatform<R = SystemRunner> {
    runner: R,
    interface: Option<String>,
    physical_interface: Option<String>,
    default_metric: u32,
    state: PlatformState,
}

impl OpenWrtPlatform<SystemRunner> {
    /// A platform backed by real absolute OpenWrt commands.
    pub fn new() -> Self {
        Self::with_runner(SystemRunner)
    }
}

impl Default for OpenWrtPlatform<SystemRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> OpenWrtPlatform<R> {
    /// Build the platform with an injected command runner.
    pub fn with_runner(runner: R) -> Self {
        Self {
            runner,
            interface: None,
            physical_interface: None,
            default_metric: 1,
            state: PlatformState {
                enabled_families: vec![Family::V4, Family::V6],
                ipv6: Ipv6Policy::Block,
                ..PlatformState::default()
            },
        }
    }

    /// Bind the tunnel interface name used by routes.
    pub fn set_interface(&mut self, interface: &str) {
        self.interface = Some(interface.to_string());
    }

    /// Bind the physical interface used for the server permit route.
    pub fn set_physical_interface(&mut self, interface: &str) {
        self.physical_interface = Some(interface.to_string());
    }

    /// Set the metric passed to default tunnel routes (netifd `metric` option).
    pub fn set_metric(&mut self, metric: u32) {
        self.default_metric = metric;
    }

    fn interface(&self) -> Result<String, PlatformError> {
        self.interface.clone().ok_or_else(|| {
            PlatformError::Refused("OpenWrt tunnel interface is not bound yet".to_string())
        })
    }

    fn physical(&self) -> Result<String, PlatformError> {
        self.physical_interface.clone().ok_or_else(|| {
            PlatformError::Refused(
                "OpenWrt physical interface is not set for the server permit".to_string(),
            )
        })
    }

    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> Result<(), PlatformError> {
        let _ = self
            .runner
            .run(program, args, stdin)
            .map_err(|error| PlatformError::Refused(format!("{program}: {error}")))?;
        Ok(())
    }

    fn run_ip(&self, args: Vec<String>) -> Result<(), PlatformError> {
        self.run("ip", &args, None)
    }

    fn refresh_nft(&self) -> Result<(), PlatformError> {
        let interface = self.interface()?;
        let rules = nft_rules(&interface, &self.state.permits)
            .map_err(|error| PlatformError::Refused(error.to_string()))?;
        self.run("nft", &["-f".to_string(), "-".to_string()], Some(&rules))
    }

    /// Explicitly remove the ordonnanz nftables table and restore normal egress.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the `nft` command fails.
    pub fn restore_host_firewall(&mut self) -> Result<(), PlatformError> {
        self.run(
            "nft",
            &[
                "delete".to_string(),
                "table".to_string(),
                "inet".to_string(),
                NFT_TABLE.to_string(),
            ],
            None,
        )?;
        self.state.drop_rule = false;
        Ok(())
    }
}

impl<R: CommandRunner> Platform for OpenWrtPlatform<R> {
    fn install_drop_rule(&mut self) -> Result<(), PlatformError> {
        self.refresh_nft()?;
        self.state.drop_rule = true;
        self.state.drop_rule_persistent = false;
        Ok(())
    }

    fn apply_routes(&mut self, plan: &TunnelPlan) -> Result<(), PlatformError> {
        let interface = self.interface()?;
        for family in &plan.families {
            let args = default_route_args("add", *family, &interface, self.default_metric)?;
            self.run_ip(args)?;
        }
        if plan.ipv6 == Ipv6Policy::Block {
            self.run_ip(blackhole_route_args("add")?)?;
            if !self.state.blocked_families.contains(&Family::V6) {
                self.state.blocked_families.push(Family::V6);
            }
        }
        self.state.routed_families = plan.families.clone();
        self.state.ipv6 = plan.ipv6;
        Ok(())
    }

    fn install_dns_capture(&mut self, ports: &[u16]) -> Result<(), PlatformError> {
        if ports.iter().any(|port| *port != 53) {
            return Err(PlatformError::Refused(
                "OpenWrt DNS capture uses the system resolver on port 53 only".to_string(),
            ));
        }
        // netifd owns DNS through peerdns; never rewrite /etc/resolv.conf here.
        self.state.dns_capture = ports.to_vec();
        self.state.resolver = ports.first().map(|_| IpAddr::from([127, 0, 0, 1]));
        Ok(())
    }

    fn install_permit(&mut self, server: SocketAddr) -> Result<(), PlatformError> {
        let physical = self.physical()?;
        let args = permit_route_args("add", server, &physical, 0)?;
        self.run_ip(args)?;
        if !self.state.permits.contains(&server) {
            self.state.permits.push(server);
        }
        self.refresh_nft()?;
        self.state.transport_protected = true;
        Ok(())
    }

    fn remove_routes(&mut self) -> Result<(), PlatformError> {
        let interface = self.interface()?;
        for family in self.state.routed_families.clone() {
            let args = default_route_args("del", family, &interface, self.default_metric)?;
            self.run_ip(args)?;
        }
        if self.state.blocked_families.contains(&Family::V6) {
            self.run_ip(blackhole_route_args("del")?)?;
            self.state.blocked_families.clear();
        }
        if !self.state.dns_capture.is_empty() {
            self.state.dns_capture.clear();
            self.state.resolver = None;
        }
        self.state.routed_families.clear();
        Ok(())
    }

    fn remove_permit(&mut self) -> Result<(), PlatformError> {
        if let Some(server) = self.state.permits.pop() {
            let physical = self.physical()?;
            let args = permit_route_args("del", server, &physical, 0)?;
            self.run_ip(args)?;
            self.refresh_nft()?;
        }
        self.state.transport_protected = !self.state.permits.is_empty();
        Ok(())
    }

    fn state(&self) -> &PlatformState {
        &self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<OpenWrtCommandCall>>>,
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
            self.calls.lock().expect("lock").push(OpenWrtCommandCall {
                program: program.to_string(),
                args: args.to_vec(),
                stdin: stdin.map(str::to_string),
            });
            Ok(String::new())
        }
    }

    #[test]
    fn absolute_commands_and_nft_route_shapes_are_openwrt_compatible() {
        assert_eq!(openwrt_program("ip"), "/sbin/ip");
        assert_eq!(openwrt_program("nft"), "/usr/sbin/nft");
        assert_eq!(openwrt_program("other"), "other");
        let rules = nft_rules(
            "tun0",
            &[
                SocketAddr::from(([203, 0, 113, 9], 443)),
                "[2001:db8::1]:443".parse().expect("v6 permit"),
            ],
        )
        .expect("rules");
        assert!(rules.contains("table inet ordonnanz"));
        assert!(rules.contains("policy drop;"));
        assert!(rules.contains("oifname \"lo\" accept"));
        assert!(rules.contains("oifname \"tun0\" accept"));
        assert!(rules.contains("meta mark 4242 accept"));
        assert!(rules.contains("ip daddr 203.0.113.9 tcp dport 443 accept"));
        assert!(rules.contains("ip6 daddr 2001:db8::1 tcp dport 443 accept"));
        assert!(nft_rules("bad\"iface", &[]).is_err());
        assert!(nft_rules("bad iface", &[]).is_err());
        assert_eq!(
            default_route_args("add", Family::V4, "tun0", 1).expect("v4 route"),
            vec!["route", "add", "default", "dev", "tun0", "metric", "1"]
        );
        assert_eq!(
            default_route_args("del", Family::V6, "tun0", 2).expect("v6 route"),
            vec![
                "-6", "route", "del", "default", "dev", "tun0", "metric", "2"
            ]
        );
        assert!(default_route_args("add", Family::V4, "bad iface", 1).is_err());
        assert!(default_route_args("replace", Family::V4, "tun0", 1).is_err());
        assert_eq!(
            blackhole_route_args("add").expect("blackhole"),
            vec!["-6", "route", "add", "blackhole", "default"]
        );
        assert_eq!(
            blackhole_route_args("del").expect("blackhole delete"),
            vec!["-6", "route", "del", "blackhole", "default"]
        );
        assert!(blackhole_route_args("nope").is_err());
        assert_eq!(
            permit_route_args("add", SocketAddr::from(([203, 0, 113, 9], 443)), "eth0", 0)
                .expect("permit v4"),
            vec![
                "route",
                "add",
                "203.0.113.9/32",
                "dev",
                "eth0",
                "metric",
                "0"
            ]
        );
        assert_eq!(
            permit_route_args("del", "[2001:db8::1]:443".parse().expect("v6"), "eth0", 0)
                .expect("permit v6"),
            vec![
                "-6",
                "route",
                "del",
                "2001:db8::1/128",
                "dev",
                "eth0",
                "metric",
                "0"
            ]
        );
        assert!(
            permit_route_args(
                "add",
                SocketAddr::from(([203, 0, 113, 9], 443)),
                "bad iface",
                0
            )
            .is_err()
        );
    }

    #[test]
    fn platform_bring_up_and_tear_down_issue_commands_and_record_state() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let mut platform = OpenWrtPlatform::with_runner(runner);
        platform.set_interface("tun0");
        platform.set_physical_interface("eth0");
        platform.set_metric(5);
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        ordonnanz_client_core::platform::bring_up(&mut platform, &plan).expect("bring up");
        let state = platform.state();
        assert!(state.drop_rule);
        assert_eq!(state.routed_families, vec![Family::V4]);
        assert_eq!(state.blocked_families, vec![Family::V6]);
        assert_eq!(state.dns_capture, vec![53]);
        assert_eq!(state.permits, vec![plan.server]);
        assert!(state.transport_protected);
        assert_eq!(state.resolver, Some(IpAddr::from([127, 0, 0, 1])));

        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 5, "DNS capture uses no command");
        assert_eq!(recorded[0].program, "nft");
        assert_eq!(recorded[0].args, vec!["-f", "-"]);
        assert!(
            recorded[0]
                .stdin
                .as_deref()
                .expect("rules")
                .contains("policy drop;")
        );
        assert_eq!(recorded[1].program, "ip");
        assert_eq!(
            recorded[1].args,
            vec!["route", "add", "default", "dev", "tun0", "metric", "5"]
        );
        assert_eq!(
            recorded[2].args,
            vec!["-6", "route", "add", "blackhole", "default"]
        );
        assert_eq!(
            recorded[3].args,
            vec![
                "route",
                "add",
                "203.0.113.9/32",
                "dev",
                "eth0",
                "metric",
                "0"
            ]
        );
        assert_eq!(recorded[4].program, "nft");
        assert!(
            recorded[4]
                .stdin
                .as_deref()
                .expect("rules")
                .contains("ip daddr 203.0.113.9 tcp dport 443 accept")
        );
        drop(recorded);

        calls.lock().expect("lock").clear();
        ordonnanz_client_core::platform::tear_down(&mut platform).expect("tear down");
        let state = platform.state();
        assert!(state.drop_rule);
        assert!(state.routed_families.is_empty());
        assert!(state.blocked_families.is_empty());
        assert!(state.dns_capture.is_empty());
        assert!(state.permits.is_empty());
        assert!(!state.transport_protected);
        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 5);
        assert_eq!(recorded[0].program, "nft");
        assert_eq!(
            recorded[1].args,
            vec!["route", "del", "default", "dev", "tun0", "metric", "5"]
        );
        assert_eq!(
            recorded[2].args,
            vec!["-6", "route", "del", "blackhole", "default"]
        );
        assert_eq!(
            recorded[3].args,
            vec![
                "route",
                "del",
                "203.0.113.9/32",
                "dev",
                "eth0",
                "metric",
                "0"
            ]
        );
        assert_eq!(recorded[4].program, "nft");
        assert!(
            !recorded[4]
                .stdin
                .as_deref()
                .expect("rules")
                .contains("203.0.113.9")
        );
        drop(recorded);

        platform.restore_host_firewall().expect("restore firewall");
        assert!(!platform.state().drop_rule);
        let last = calls.lock().expect("lock").last().cloned().expect("call");
        assert_eq!(last.args, vec!["delete", "table", "inet", "ordonnanz"]);
    }

    #[test]
    fn platform_rejects_missing_interfaces_and_unsupported_dns_ports() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let mut platform = OpenWrtPlatform::with_runner(runner);
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        assert!(matches!(
            platform.install_drop_rule(),
            Err(PlatformError::Refused(_))
        ));
        assert!(matches!(
            platform.apply_routes(&plan),
            Err(PlatformError::Refused(_))
        ));
        assert!(matches!(
            platform.install_permit(plan.server),
            Err(PlatformError::Refused(_))
        ));
        platform.set_interface("tun0");
        assert!(platform.install_dns_capture(&[53]).is_ok());
        assert!(platform.install_dns_capture(&[53, 853]).is_err());
        assert!(matches!(
            platform.install_permit(plan.server),
            Err(PlatformError::Refused(_))
        ));
        assert_eq!(calls.lock().expect("lock").len(), 0);
    }

    #[test]
    fn openwrt_packaging_files_match_the_netifd_procd_and_musl_contract() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let proto = std::fs::read_to_string(root.join("packaging/openwrt/ordonnanz.sh"))
            .expect("proto handler");
        for needle in [
            "PROTO_DEFAULT_OPTIONS=\"peerdns defaultroute metric\"",
            "proto_ordonnanz_init_config()",
            "proto_ordonnanz_setup()",
            "proto_ordonnanz_teardown()",
            "proto_send_update",
            "procd_open_instance",
            "procd_set_param command /usr/libexec/ordonnanz-helper",
            "/usr/bin/ordonnanzd serve",
            "/usr/bin/ordonnanz up",
            "/usr/bin/ordonnanz down",
            "proto_notify_error",
        ] {
            assert!(proto.contains(needle), "proto handler lacks {needle}");
        }
        assert!(!proto.contains(">/etc/resolv.conf"));
        assert!(!proto.contains("> /etc/resolv.conf"));
        assert!(!proto.contains("tee /etc/resolv.conf"));
        let init = std::fs::read_to_string(root.join("packaging/openwrt/ordonnanz.init"))
            .expect("init script");
        for needle in [
            "USE_PROCD=1",
            "start_service()",
            "procd_open_instance",
            "procd_set_param respawn",
            "/usr/bin/ordonnanzd serve",
            "/usr/libexec/ordonnanz-helper",
            "service_triggers()",
            "reload_service()",
        ] {
            assert!(init.contains(needle), "init script lacks {needle}");
        }
        let config = std::fs::read_to_string(root.join("packaging/openwrt/ordonnanz.config"))
            .expect("UCI config");
        for needle in ["peerdns", "defaultroute", "metric", "control_socket"] {
            assert!(config.contains(needle), "UCI config lacks {needle}");
        }
        let makefile = std::fs::read_to_string(root.join("packaging/openwrt/Makefile"))
            .expect("OpenWrt Makefile");
        for needle in [
            "PKG_NAME:=ordonnanz",
            "Package/ordonnanz",
            "kmod-tun",
            "nftables",
            "firewall4",
            "lib/netifd/proto/ordonnanz.sh",
            "/etc/init.d/ordonnanz",
            "etc/config/ordonnanz",
            "musl",
            "cargo build --release --locked --offline --target",
        ] {
            assert!(makefile.contains(needle), "OpenWrt Makefile lacks {needle}");
        }
        let readme = std::fs::read_to_string(root.join("packaging/openwrt/README.md"))
            .expect("OpenWrt README");
        for needle in ["musl", "apk", "Attended Sysupgrade", "peerdns"] {
            assert!(readme.contains(needle), "OpenWrt README lacks {needle}");
        }
    }
}
