//! The macOS bring-up loop: ask the privileged utun helper, then run the shared flow loop
//! over the received utun descriptor. Teardown removes routes, PF state and DNS overrides.
//!
//! Invariants: the helper is the only privileged process; the daemon owns the received utun
//! descriptor and drops it on teardown; the outbound server address is pinned before routes
//! change; failures tear the machine state down instead of leaving a half-open tunnel.
//! Session orchestration (runtime, DNS resolver, routed flow loop, watcher, probes and
//! teardown) is shared with Linux in [`crate::driver_session`].

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::Runtime;
use ordonnanz_client_core::connector::OutboundConfig;
use ordonnanz_client_core::dns_server::{
    LocalDnsBinder, LocalResolver, ResolutionObserver, SplitDnsUpstream,
    spawn_runtime_split_resolver_with_observer,
};
use ordonnanz_client_core::outbound::OutboundError;
use ordonnanz_dns::PipelineConfig;
use ordonnanz_ipc::{Envelope, Reply, Request, Response, Route};
use ordonnanz_platform::helper_client;
use ordonnanz_platform::macos::{
    DefaultRoute, UtunDevice, bind_socket_to_interface, default_route_interface,
    default_route_snapshot, system_dns_servers,
};

use crate::UpArgs;
use crate::driver_session::{
    RunningTunnel as SharedRunningTunnel, SessionDns, SessionOptions, SessionPlatform,
    SessionProbeMode, TunnelCleanupPending, start_session as start_shared_session,
    transport_permit_rules,
};
use crate::tun_routing::DirectEgress;

#[derive(Debug)]
struct HelperDenied(String);

impl std::fmt::Display for HelperDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "helper permission denied: {}", self.0)
    }
}

impl std::error::Error for HelperDenied {}

const ROUTE_METRIC: u32 = 4242;
/// Address assigned to the host side of the utun interface; the netstack gateway is
/// `10.0.0.1`.
const TUN_ADDRESS_CIDR: &str = "10.0.0.2/24";

/// A long-lived utun tunnel started by `ordonnanzd serve --helper-socket ...` on macOS.
pub type RunningTunnel = SharedRunningTunnel<MacosSession>;

pub(crate) struct HelperLink {
    stream: UnixStream,
    snapshot: u64,
    // If PF rejects a revoke, keep that port reserved until helper teardown clears the anchor.
    reserved_test_ports: Vec<std::os::fd::OwnedFd>,
}

impl HelperLink {
    fn request(&mut self, request: Request) -> Result<(Reply, Option<std::os::fd::OwnedFd>)> {
        request_on_stream(&mut self.stream, &mut self.snapshot, request)
    }

    fn allow_direct(&mut self, destination: SocketAddr) -> Result<()> {
        let (reply, _) = self.request(Request::AllowDirect { destination })?;
        match reply.response {
            Response::Ok => Ok(()),
            Response::Rejected {
                reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
            } => bail!("helper permission denied: {detail}"),
            other => bail!("helper refused direct permit: {other:?}"),
        }
    }
}

struct MacosDirectEgress {
    helper: Arc<Mutex<HelperLink>>,
    direct_only: bool,
}

/// Keep the bound port reserved until the matching PF rule has been removed.
pub(crate) struct TestSocketPermit {
    helper: Arc<Mutex<HelperLink>>,
    socket: Option<std::os::fd::OwnedFd>,
    source_port: u16,
    destination: SocketAddr,
    udp: bool,
}

impl Drop for TestSocketPermit {
    fn drop(&mut self) {
        let helper = self.helper.clone();
        let socket = self.socket.take();
        let request = Request::SetTestSocketPermit {
            source_port: self.source_port,
            destination: self.destination,
            udp: self.udp,
            enabled: false,
        };
        tokio::task::spawn_blocking(move || {
            if let Ok(mut helper) = helper.lock() {
                for _ in 0..2 {
                    if matches!(
                        helper.request(request.clone()),
                        Ok((
                            Reply {
                                response: Response::Ok,
                                ..
                            },
                            _
                        ))
                    ) {
                        return;
                    }
                }
                helper.reserved_test_ports.extend(socket);
                eprintln!(
                    "ordonnanzd: test port remains reserved until the helper clears the firewall"
                );
            }
        });
    }
}

impl DirectEgress for MacosDirectEgress {
    fn allow_test_socket(
        &self,
        socket: std::os::fd::OwnedFd,
        source_port: u16,
        destination: SocketAddr,
        udp: bool,
    ) -> std::io::Result<TestSocketPermit> {
        let mut helper = self
            .helper
            .lock()
            .map_err(|_| std::io::Error::other("helper lock is poisoned"))?;
        let (reply, _) = helper
            .request(Request::SetTestSocketPermit {
                source_port,
                destination,
                udp,
                enabled: true,
            })
            .map_err(std::io::Error::other)?;
        if reply.response != Response::Ok {
            return Err(std::io::Error::other(
                "The helper could not permit the direct test socket.",
            ));
        }
        Ok(TestSocketPermit {
            helper: self.helper.clone(),
            socket: Some(socket),
            source_port,
            destination,
            udp,
        })
    }

    fn allow_direct(&self, destination: SocketAddr) -> Result<(), OutboundError> {
        if self.direct_only {
            return Ok(());
        }
        let mut link = self.helper.lock().map_err(|_| {
            OutboundError::Io(std::io::Error::other("helper connection lock is poisoned"))
        })?;
        link.allow_direct(destination).map_err(|error| {
            OutboundError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                ordonnanz_observe::redaction::redact(&format!(
                    "direct destination permit failed: {error:#}"
                )),
            ))
        })
    }

    fn interface(&self) -> std::io::Result<String> {
        default_route_interface()
    }

    fn bind_socket(
        &self,
        fd: std::os::fd::RawFd,
        address: SocketAddr,
        interface: &str,
    ) -> std::io::Result<()> {
        bind_socket_to_interface(fd, interface, address.is_ipv6())
    }
}

struct MacosLocalDnsBinder {
    interface: Option<String>,
}

impl LocalDnsBinder for MacosLocalDnsBinder {
    fn bind(&self, socket: &UdpSocket, target: SocketAddr) -> Result<(), ordonnanz_dns::DnsError> {
        let interface = self.interface.as_deref().ok_or_else(|| {
            ordonnanz_dns::DnsError::Upstream(
                "no physical default interface is available for local DNS".to_string(),
            )
        })?;
        bind_socket_to_interface(socket.as_raw_fd(), interface, target.is_ipv6())
            .map_err(|error| ordonnanz_dns::DnsError::Upstream(error.to_string()))
    }
}

fn direct_dns_targets(dns: &PipelineConfig, system_servers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut targets = Vec::new();
    for server in &dns.servers {
        let address = server.address.trim();
        if address == "local" {
            for target in system_servers {
                if !targets.contains(target) {
                    targets.push(*target);
                }
            }
        } else if matches!(server.detour.as_deref(), None | Some("direct")) {
            let Some(rest) = address.strip_prefix("udp://") else {
                continue;
            };
            let Ok(addresses) = rest.to_socket_addrs() else {
                continue;
            };
            if let Some(target) = addresses.into_iter().next()
                && !targets.contains(&target)
            {
                targets.push(target);
            }
        }
    }
    targets
}

pub(crate) struct MacosSession {
    initial_network: DefaultRoute,
    helper: Option<Arc<Mutex<HelperLink>>>,
    direct_only: bool,
}

impl SessionPlatform for MacosSession {
    type Device = UtunDevice;

    fn set_profile_switch_guard(&self, enabled: bool) -> Result<()> {
        let helper = self
            .helper
            .as_ref()
            .context("the tunnel helper session is unavailable")?;
        let mut link = helper
            .lock()
            .map_err(|_| anyhow::anyhow!("helper lock is poisoned"))?;
        expect_ok(&link.request(Request::SetProfileSwitchGuard { enabled })?.0)
    }

    fn profile_mark() -> Option<u32> {
        None
    }

    fn probe_mode() -> SessionProbeMode {
        SessionProbeMode::CheckResolver
    }

    fn prepare(_args: &UpArgs, options: &SessionOptions) -> Result<Self> {
        Ok(Self {
            initial_network: default_route_snapshot().unwrap_or_default(),
            helper: None,
            direct_only: options.direct_only,
        })
    }

    fn prepare_dns(
        &mut self,
        _args: &UpArgs,
        profile_dns: &PipelineConfig,
        outbound: Option<&OutboundConfig>,
        runtime_state: &Arc<Runtime>,
        runtime_handle: &tokio::runtime::Handle,
        dns_timeout: Duration,
    ) -> Result<SessionDns> {
        let local_system_servers: Vec<SocketAddr> = system_dns_servers()
            .unwrap_or_default()
            .into_iter()
            .filter(|address| !address.is_loopback() && !address.is_unspecified())
            .map(|address| SocketAddr::new(address, 53))
            .collect();
        let direct_dns = direct_dns_targets(profile_dns, &local_system_servers);
        let binder: Option<Arc<dyn LocalDnsBinder>> = Some(Arc::new(MacosLocalDnsBinder {
            interface: self.initial_network.interface.clone(),
        }));
        let upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync> = match outbound {
            Some(outbound) => Arc::new(SplitDnsUpstream::new(
                outbound.clone(),
                dns_timeout,
                runtime_handle.clone(),
                Arc::clone(runtime_state),
                local_system_servers,
                binder,
                None,
            )),
            None => Arc::new(SplitDnsUpstream::new_direct(
                dns_timeout,
                Arc::clone(runtime_state),
                local_system_servers,
                binder,
                None,
            )),
        };
        Ok(SessionDns {
            upstream,
            direct_dns,
        })
    }

    fn spawn_resolver(
        &mut self,
        runtime_state: &Arc<Runtime>,
        upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync>,
        observer: ResolutionObserver,
    ) -> Result<LocalResolver> {
        spawn_runtime_split_resolver_with_observer(Arc::clone(runtime_state), upstream, observer)
            .map_err(Into::into)
    }

    fn connect_and_bring_up(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permit_server: SocketAddr,
        redirect_port: Option<u16>,
        direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        self.connect_with_transport_permits(
            args,
            options,
            &BTreeSet::from([permit_server]),
            redirect_port,
            direct_dns,
        )
    }

    fn connect_with_transport_permits(
        &mut self,
        args: &UpArgs,
        options: &SessionOptions,
        permits: &BTreeSet<SocketAddr>,
        redirect_port: Option<u16>,
        direct_dns: &[SocketAddr],
    ) -> Result<Self::Device> {
        let socket = args.helper_socket.to_string_lossy().to_string();
        let mut stream = helper_client::connect(&socket)
            .with_context(|| format!("cannot connect to helper at {socket}"))?;
        let mut snapshot = 1_u64;
        let tun = match bring_up(
            &mut stream,
            &mut snapshot,
            args,
            permits,
            redirect_port,
            if options.kill_switch { &[] } else { direct_dns },
            options.private_direct && !options.direct_only,
        ) {
            Ok(tun) => tun,
            Err(error) => {
                shutdown_helper(&mut stream, &mut snapshot).context(TunnelCleanupPending)?;
                if let Some(denied) = error.downcast_ref::<HelperDenied>() {
                    return Err(anyhow::anyhow!(
                        "{denied} (hint: authorize the privileged helper)"
                    ));
                }
                return Err(error);
            }
        };
        self.helper = Some(Arc::new(Mutex::new(HelperLink {
            stream,
            snapshot,
            reserved_test_ports: Vec::new(),
        })));
        Ok(tun)
    }

    fn post_bring_up(&mut self, _args: &UpArgs, _device: &Self::Device) -> Result<()> {
        Ok(())
    }

    fn direct_egress(&self) -> Option<Arc<dyn DirectEgress>> {
        self.helper.as_ref().map(|helper| {
            Arc::new(MacosDirectEgress {
                helper: Arc::clone(helper),
                direct_only: self.direct_only,
            }) as Arc<dyn DirectEgress>
        })
    }

    fn transport_protected(&self, _args: &UpArgs) -> bool {
        true
    }

    fn tunnel_egress(&self, _args: &UpArgs, permit_server: SocketAddr) -> Option<IpAddr> {
        Some(permit_server.ip())
    }

    fn proxy_override(&mut self, _report: bool) -> bool {
        true
    }

    fn fault(&self) -> Option<String> {
        if self
            .helper
            .as_ref()
            .and_then(|helper| helper.try_lock().ok())
            .is_some_and(|link| helper_client::peer_closed(&link.stream))
        {
            return Some("macOS TUN helper disconnected".into());
        }
        let current = default_route_snapshot().ok()?;
        if current != self.initial_network {
            return Some(format!(
                "network changed: {} -> {}",
                self.initial_network.summary(),
                current.summary()
            ));
        }
        None
    }

    fn teardown(&mut self) {
        let _ = self.teardown_checked();
    }

    fn teardown_checked(&mut self) -> Result<()> {
        let Some(helper) = self.helper.take() else {
            return Ok(());
        };
        let mut link = helper
            .lock()
            .map_err(|_| anyhow::anyhow!("helper lock is poisoned"))?;
        let HelperLink {
            stream, snapshot, ..
        } = &mut *link;
        shutdown_helper(stream, snapshot)
    }
}

/// Start a long-lived helper/utun tunnel on macOS.
///
/// # Errors
///
/// Returns an error when the profile or helper cannot be prepared, a hard leak invariant
/// fails, or the tunnel runtime cannot be started; partial state is torn down.
pub(crate) fn start_session(args: &UpArgs, options: SessionOptions) -> Result<RunningTunnel> {
    start_shared_session::<MacosSession>(args, options)
}

pub(crate) fn set_kill_switch(args: &UpArgs, enabled: bool) -> Result<()> {
    let socket = args.helper_socket.to_string_lossy();
    let mut stream = helper_client::connect(&socket)?;
    let mut snapshot = 1;
    let request = if enabled {
        Request::HoldKillSwitch {
            bootstrap_dns: Vec::new(),
        }
    } else {
        Request::ReleaseKillSwitch
    };
    expect_ok(&request_on_stream(&mut stream, &mut snapshot, request)?.0)
}

pub(crate) fn with_guarded_endpoint_dns<T>(
    args: &UpArgs,
    resolve: impl FnOnce(&mut dyn FnMut(&OutboundConfig) -> Result<SocketAddr>) -> Result<T>,
    stop: Option<&tokio::sync::watch::Receiver<()>>,
) -> Result<T> {
    let mut stream = helper_client::connect(&args.helper_socket.to_string_lossy())?;
    let mut snapshot = 1;
    expect_ok(
        &request_on_stream(
            &mut stream,
            &mut snapshot,
            Request::HoldKillSwitch {
                bootstrap_dns: Vec::new(),
            },
        )?
        .0,
    )?;
    let permit = |source_port, destination, enabled| {
        expect_ok(
            &request_on_stream(
                &mut stream,
                &mut snapshot,
                Request::SetTestSocketPermit {
                    source_port,
                    destination,
                    udp: true,
                    enabled,
                },
            )?
            .0,
        )
    };
    crate::driver_session::with_scoped_endpoint_dns(
        resolve,
        stop,
        default_route_interface,
        system_dns_servers,
        |socket, physical, address| {
            bind_socket_to_interface(socket.as_raw_fd(), physical, address.is_ipv6())
        },
        permit,
    )
}

pub(crate) fn set_idle_profile_switch_guard(args: &UpArgs, enabled: bool) -> Result<()> {
    let socket = args.helper_socket.to_string_lossy();
    let mut stream = helper_client::connect(&socket)?;
    let mut snapshot = 1;
    expect_ok(
        &request_on_stream(
            &mut stream,
            &mut snapshot,
            Request::SetProfileSwitchGuard { enabled },
        )?
        .0,
    )
}

fn bring_up(
    stream: &mut UnixStream,
    snapshot: &mut u64,
    args: &UpArgs,
    permits: &BTreeSet<SocketAddr>,
    redirect_port: Option<u16>,
    direct_dns: &[SocketAddr],
    private_direct: bool,
) -> Result<UtunDevice> {
    let (reply, descriptor) = request_on_stream(
        stream,
        snapshot,
        Request::OpenTun {
            name: args.interface.clone(),
            mtu: args.mtu,
        },
    )?;
    let info = match reply.response {
        Response::Tun(info) => info,
        Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
        } => return Err(HelperDenied(detail).into()),
        other => bail!("helper refused OpenTun: {other:?}"),
    };
    let descriptor = descriptor.context("the helper did not pass the utun descriptor")?;
    let tun = UtunDevice::from_fd(descriptor, info.name.clone(), info.mtu);
    println!("ordonnanzd: interface {} up, mtu {}", info.name, info.mtu);

    expect_ok(
        &request_on_stream(
            stream,
            snapshot,
            Request::SetAddress {
                cidr: TUN_ADDRESS_CIDR.to_string(),
            },
        )?
        .0,
    )?;

    expect_ok(
        &request_on_stream(
            stream,
            snapshot,
            Request::ApplyFirewall {
                rules: transport_permit_rules(permits),
                allowed_marks: Vec::new(),
            },
        )?
        .0,
    )?;
    for destination in direct_dns {
        expect_ok(
            &request_on_stream(
                stream,
                snapshot,
                Request::AllowDirect {
                    destination: *destination,
                },
            )?
            .0,
        )?;
    }

    let routes = vec![
        Route {
            destination: "0.0.0.0/1".to_string(),
            gateway: None,
            interface: info.name.clone(),
            metric: ROUTE_METRIC,
        },
        Route {
            destination: "128.0.0.0/1".to_string(),
            gateway: None,
            interface: info.name.clone(),
            metric: ROUTE_METRIC,
        },
    ];
    expect_ok(&request_on_stream(stream, snapshot, Request::ApplyRoutes { routes })?.0)?;
    expect_ok(
        &request_on_stream(
            stream,
            snapshot,
            Request::ApplyBypass {
                prefixes: Vec::new(),
                private_direct,
            },
        )?
        .0,
    )?;
    expect_ok(
        &request_on_stream(
            stream,
            snapshot,
            Request::SetDnsCapture {
                enabled: true,
                redirect_port,
            },
        )?
        .0,
    )?;
    Ok(tun)
}

fn request_on_stream(
    stream: &mut UnixStream,
    snapshot: &mut u64,
    request: Request,
) -> Result<(Reply, Option<std::os::fd::OwnedFd>)> {
    loop {
        *snapshot += 1;
        let (reply, descriptor) =
            helper_client::request(stream, &Envelope::new(*snapshot, request.clone()))
                .context("helper request failed")?;
        if let Response::Rejected {
            reason:
                ordonnanz_ipc::RejectReason::StaleSnapshot {
                    current,
                    offered: _,
                },
        } = &reply.response
        {
            *snapshot = *current;
            continue;
        }
        return Ok((reply, descriptor));
    }
}

fn expect_ok(reply: &Reply) -> Result<()> {
    match &reply.response {
        Response::Ok => Ok(()),
        Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
        } => Err(HelperDenied(detail.clone()).into()),
        other => bail!("helper refused the request: {other:?}"),
    }
}

fn shutdown_helper(stream: &mut UnixStream, snapshot: &mut u64) -> Result<()> {
    // The helper replies only after DNS restoration, route removal and PF cleanup.
    // Keep the write bounded separately and leave time for the desktop's 30s request.
    stream.set_read_timeout(Some(Duration::from_secs(12)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let (reply, _) = request_on_stream(stream, snapshot, Request::Shutdown)?;
    if reply.snapshot != *snapshot {
        bail!("helper shutdown acknowledgement belongs to another request");
    }
    expect_ok(&reply)
}

pub(crate) fn repair_interrupted_session(args: &UpArgs) -> Result<()> {
    let mut stream = helper_client::connect(&args.helper_socket.to_string_lossy())?;
    let mut snapshot = 1;
    stream.set_read_timeout(Some(Duration::from_secs(12)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let (reply, _) = request_on_stream(&mut stream, &mut snapshot, Request::ReconcileOwnedState)?;
    if reply.snapshot != snapshot {
        bail!("helper reconciliation acknowledgement belongs to another request");
    }
    expect_reconciled(&reply)?;
    let _ = request_on_stream(&mut stream, &mut snapshot, Request::FlushDnsCache);
    Ok(())
}

fn expect_reconciled(reply: &Reply) -> Result<()> {
    match &reply.response {
        Response::Ok | Response::Reconciled { .. } => Ok(()),
        Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::PermissionDenied { detail },
        } => Err(HelperDenied(detail.clone()).into()),
        other => bail!("helper refused recovery reconciliation: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_ipc::{RejectReason, decode, encode_reply};
    use std::io::{Read, Write};
    use std::thread;

    #[test]
    fn shutdown_waits_for_slow_cleanup_and_requires_the_matching_reply() {
        for (delay, offset) in [(3200, 0), (0, 1)] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let worker = thread::spawn(move || {
                let (body, _) = helper_client::receive_message(&server).unwrap().unwrap();
                let request = decode(&body, 0).unwrap();
                assert!(matches!(request.request, Request::Shutdown));
                thread::sleep(Duration::from_millis(delay));
                let reply =
                    encode_reply(&Reply::new(request.snapshot + offset, Response::Ok)).unwrap();
                helper_client::send_reply(&mut server, &reply, None).unwrap();
            });
            let mut snapshot = 4;
            let result = shutdown_helper(&mut client, &mut snapshot);
            worker.join().unwrap();
            assert_eq!(result.is_ok(), offset == 0);
        }
    }

    #[test]
    fn helper_disconnect_is_detected_without_waiting_for_a_request() {
        let (stream, peer) = UnixStream::pair().expect("helper socket pair");
        assert!(!helper_client::peer_closed(&stream));
        drop(peer);
        assert!(helper_client::peer_closed(&stream));
    }

    #[test]
    fn request_rebases_after_a_stale_helper_snapshot_reply() {
        let (mut client, mut server) = UnixStream::pair().expect("pair");
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            let responses = [
                Response::Rejected {
                    reason: RejectReason::StaleSnapshot {
                        offered: 2,
                        current: 7,
                    },
                },
                Response::Ok,
            ];
            for response in responses {
                let mut header = [0_u8; 4];
                server.read_exact(&mut header).expect("header");
                let length = u32::from_be_bytes(header) as usize;
                let mut body = vec![0_u8; length];
                server.read_exact(&mut body).expect("body");
                let envelope = decode(&body, 0).expect("decode");
                seen.push(envelope.snapshot);
                let reply =
                    encode_reply(&Reply::new(envelope.snapshot, response)).expect("encode reply");
                server
                    .write_all(&(reply.len() as u32).to_be_bytes())
                    .expect("reply header");
                server.write_all(&reply).expect("reply body");
            }
            seen
        });
        let mut snapshot = 1;
        let (reply, _) =
            request_on_stream(&mut client, &mut snapshot, Request::Shutdown).expect("request");
        assert!(matches!(reply.response, Response::Ok));
        assert_eq!(snapshot, 8);
        let seen = handle.join().expect("join");
        assert_eq!(seen, vec![2, 8]);
    }
}
