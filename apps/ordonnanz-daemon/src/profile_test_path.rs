//! Test-only transport to one profile endpoint with an explicit egress and no fallback.
//! The loopback relay owns scoped firewall permits and leaves system routes unchanged.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use ordonnanz_client_core::{
    connector::{OutboundConfig, connect_outbound, connect_outbound_udp},
    outbound::{OutboundError, OutboundIo},
};
use ordonnanz_core::Target;
use tokio::{
    net::{TcpListener, TcpSocket, UdpSocket},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
};

use crate::tun_routing::DirectEgress;
#[cfg(unix)]
use std::os::fd::RawFd as RawSocket;
#[cfg(windows)]
use std::os::windows::io::RawSocket;

pub(crate) enum TestEgress {
    /// Use precisely the connected outbound, including in proxy-only mode.
    Vpn(Box<OutboundConfig>, Target),
    /// Socket to one resolved endpoint, with physical binding when a TUN is installed.
    Direct {
        endpoint: SocketAddr,
        bound: Option<(std::sync::Arc<dyn DirectEgress>, String)>,
    },
}

#[cfg(target_os = "macos")]
use {crate::driver_macos::TestSocketPermit, std::os::fd::OwnedFd as OwnedSocket};
#[cfg(target_os = "windows")]
use {crate::driver_windows::TestSocketPermit, std::os::windows::io::OwnedSocket};

pub(crate) struct TestTcp {
    pub(crate) stream: Box<dyn OutboundIo>,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    _permit: Option<TestSocketPermit>,
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
async fn permit_bound_socket(
    egress: std::sync::Arc<dyn DirectEgress>,
    socket: OwnedSocket,
    source_port: u16,
    endpoint: SocketAddr,
    udp: bool,
) -> io::Result<TestSocketPermit> {
    tokio::task::spawn_blocking(move || {
        egress.allow_test_socket(socket, source_port, endpoint, udp)
    })
    .await
    .map_err(io::Error::other)?
}

impl TestEgress {
    fn failure_detail(&self) -> &'static str {
        match self {
            Self::Vpn(..) => "Could not reach the profile server through the current VPN.",
            Self::Direct { .. } => "Could not reach the profile server over direct internet.",
        }
    }

    pub(crate) async fn tcp(&self) -> Result<TestTcp, OutboundError> {
        match self {
            Self::Vpn(outbound, target) => Ok(TestTcp {
                stream: connect_outbound(outbound, target.clone()).await?,
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                _permit: None,
            }),
            Self::Direct { endpoint, bound } => {
                let socket = if endpoint.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                if let Some((egress, interface)) = bound {
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::fd::AsFd as _;
                        ordonnanz_transport::apply_socket_mark_async(
                            socket.as_fd().try_clone_to_owned()?,
                            ordonnanz_platform::linux::network::TRANSPORT_MARK,
                        )
                        .await?;
                    }
                    egress.bind_socket(raw_socket(&socket), *endpoint, interface)?;
                }
                #[cfg(target_os = "macos")]
                let permit = if let Some((egress, _)) = bound {
                    use std::os::fd::AsFd as _;
                    let wildcard = if endpoint.is_ipv4() {
                        ([0, 0, 0, 0], 0).into()
                    } else {
                        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                    };
                    socket.bind(wildcard)?;
                    Some(
                        permit_bound_socket(
                            egress.clone(),
                            socket.as_fd().try_clone_to_owned()?,
                            socket.local_addr()?.port(),
                            *endpoint,
                            false,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                #[cfg(target_os = "windows")]
                let permit = if let Some((egress, _)) = bound {
                    use std::os::windows::io::AsSocket as _;
                    Some(
                        permit_bound_socket(
                            egress.clone(),
                            socket.as_socket().try_clone_to_owned()?,
                            socket.local_addr()?.port(),
                            *endpoint,
                            false,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                Ok(TestTcp {
                    stream: Box::new(socket.connect(*endpoint).await?),
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    _permit: permit,
                })
            }
        }
    }

    async fn udp(self, local: UdpSocket) -> Result<(), OutboundError> {
        let mut buffer = vec![0; 65_535];
        let (first, client) = local.recv_from(&mut buffer).await?;
        local.connect(client).await?;
        match self {
            Self::Vpn(outbound, target) => {
                let (mut send, mut receive) =
                    connect_outbound_udp(&outbound, target).await?.into_halves();
                send.send_datagram(&buffer[..first]).await?;
                loop {
                    tokio::select! {
                        len = local.recv(&mut buffer) => { send.send_datagram(&buffer[..len?]).await?; }
                        answer = receive.recv_datagram() => { local.send(&answer?).await?; }
                    }
                }
            }
            Self::Direct { endpoint, bound } => {
                let source = if endpoint.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                };
                #[cfg(target_os = "windows")]
                let source = if let Some((_, interface)) = &bound {
                    let interface = interface.clone();
                    tokio::task::spawn_blocking(move || {
                        ordonnanz_platform::windows::primary_interface_address(
                            &interface,
                            endpoint.is_ipv6(),
                        )
                    })
                    .await
                    .map_err(io::Error::other)??
                } else {
                    source
                };
                let remote = UdpSocket::bind(SocketAddr::new(source, 0)).await?;
                #[cfg(not(target_os = "windows"))]
                if let Some((egress, interface)) = &bound {
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::fd::AsFd as _;
                        ordonnanz_transport::apply_socket_mark_async(
                            remote.as_fd().try_clone_to_owned()?,
                            ordonnanz_platform::linux::network::TRANSPORT_MARK,
                        )
                        .await?;
                    }
                    egress.bind_socket(raw_socket(&remote), endpoint, interface)?;
                }
                #[cfg(target_os = "macos")]
                let _permit = if let Some((egress, _)) = bound {
                    use std::os::fd::AsFd as _;
                    Some(
                        permit_bound_socket(
                            egress,
                            remote.as_fd().try_clone_to_owned()?,
                            remote.local_addr()?.port(),
                            endpoint,
                            true,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                #[cfg(target_os = "windows")]
                let _permit = if let Some((egress, interface)) = bound {
                    use std::os::windows::io::AsSocket as _;
                    ordonnanz_platform::windows::bind_socket_to_interface(
                        raw_socket(&remote),
                        &interface,
                        endpoint.is_ipv6(),
                    )?;
                    Some(
                        permit_bound_socket(
                            egress,
                            remote.as_socket().try_clone_to_owned()?,
                            remote.local_addr()?.port(),
                            endpoint,
                            true,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                remote.connect(endpoint).await?;
                remote.send(&buffer[..first]).await?;
                let mut answer = vec![0; 65_535];
                loop {
                    tokio::select! {
                        len = local.recv(&mut buffer) => { remote.send(&buffer[..len?]).await?; }
                        len = remote.recv(&mut answer) => { local.send(&answer[..len?]).await?; }
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn raw_socket(socket: &impl std::os::fd::AsRawFd) -> RawSocket {
    socket.as_raw_fd()
}

#[cfg(windows)]
fn raw_socket(socket: &impl std::os::windows::io::AsRawSocket) -> RawSocket {
    socket.as_raw_socket()
}

pub(crate) struct TestRelay {
    task: JoinHandle<()>,
    failures: mpsc::Receiver<&'static str>,
}

impl TestRelay {
    /// Bind one loopback port and point the test connector at it, retaining its original TLS and
    /// HTTP handshake identity. The relay uses only the chosen egress and server.
    pub(crate) async fn start(
        outbound: &mut OutboundConfig,
        egress: TestEgress,
    ) -> io::Result<Self> {
        let failure_detail = egress.failure_detail();
        let (report_failure, failures) = mpsc::channel(1);
        let (address, task) = if outbound.uses_quic() {
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            let address = socket.local_addr()?;
            let task = tokio::spawn(async move {
                if egress.udp(socket).await.is_err() {
                    let _ = report_failure.try_send(failure_detail);
                }
            });
            (address, task)
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let egress = std::sync::Arc::new(egress);
            let task = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = connections.join_next(), if !connections.is_empty() => {}
                        accepted = listener.accept(), if connections.len() < 4 => {
                            let Ok((mut client, _)) = accepted else { break };
                            let egress = egress.clone();
                            let report_failure = report_failure.clone();
                            connections.spawn(async move {
                                match egress.tcp().await {
                                    Ok(mut remote) => {
                                        let _ = tokio::io::copy_bidirectional(&mut client, &mut remote.stream).await;
                                    }
                                    Err(_) => {
                                        let _ = report_failure.try_send(failure_detail);
                                    }
                                }
                            });
                        }
                    }
                }
            });
            (address, task)
        };
        outbound.pin_server(address);
        outbound.set_mark(None);
        Ok(Self { task, failures })
    }

    /// Report failure to open the selected path before the connector reads relay EOF.
    pub(crate) async fn wait_for_failure(&mut self) -> &'static str {
        match self.failures.recv().await {
            Some(detail) => detail,
            None => std::future::pending().await,
        }
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}
