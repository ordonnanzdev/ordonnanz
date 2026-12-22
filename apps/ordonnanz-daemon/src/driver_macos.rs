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
    SessionProbeMode, start_session as start_shared_session, transport_permit_rules,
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
}

impl DirectEgress for MacosDirectEgress {
    fn allow_direct(&self, destination: SocketAddr) -> Result<(), OutboundError> {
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
}

impl SessionPlatform for MacosSession {
    type Device = UtunDevice;

    fn profile_mark() -> Option<u32> {
        None
    }

    fn probe_mode() -> SessionProbeMode {
        SessionProbeMode::CheckResolver
    }

    fn prepare(_args: &UpArgs, _options: &SessionOptions) -> Result<Self> {
        Ok(Self {
            initial_network: default_route_snapshot().unwrap_or_default(),
            helper: None,
        })
    }

    fn prepare_dns(
        &mut self,
        _args: &UpArgs,
        profile_dns: &PipelineConfig,
        outbound: &OutboundConfig,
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
        let upstream: Arc<dyn ordonnanz_dns::Upstream + Send + Sync> =
            Arc::new(SplitDnsUpstream::new(
                outbound.clone(),
                dns_timeout,
                runtime_handle.clone(),
                Arc::clone(runtime_state),
                local_system_servers,
                binder,
                None,
            ));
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
        _options: &SessionOptions,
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
            direct_dns,
        ) {
            Ok(tun) => tun,
            Err(error) => {
                teardown(&mut stream, &mut snapshot);
                if let Some(denied) = error.downcast_ref::<HelperDenied>() {
                    return Err(anyhow::anyhow!(
                        "{denied} (hint: authorize the privileged helper)"
                    ));
                }
                return Err(error);
            }
        };
        self.helper = Some(Arc::new(Mutex::new(HelperLink { stream, snapshot })));
        Ok(tun)
    }

    fn post_bring_up(&mut self, _args: &UpArgs, _device: &Self::Device) -> Result<()> {
        Ok(())
    }

    fn direct_egress(&self) -> Option<Arc<dyn DirectEgress>> {
        self.helper.as_ref().map(|helper| {
            Arc::new(MacosDirectEgress {
                helper: Arc::clone(helper),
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
        if let Some(helper) = self.helper.take()
            && let Ok(mut link) = helper.lock()
        {
            let _ = link.request(Request::Shutdown);
        }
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

fn bring_up(
    stream: &mut UnixStream,
    snapshot: &mut u64,
    args: &UpArgs,
    permits: &BTreeSet<SocketAddr>,
    redirect_port: Option<u16>,
    direct_dns: &[SocketAddr],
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

fn teardown(stream: &mut UnixStream, snapshot: &mut u64) {
    let _ = request_on_stream(stream, snapshot, Request::Shutdown);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_ipc::{RejectReason, decode, encode_reply};
    use std::io::{Read, Write};
    use std::thread;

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
