//! Private transport generations. The stable owner routes every flow and retains the TUN,
//! resolver and direct-egress permits. Only pinned outbound connections cross this socket.
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener as Listener, UnixStream as Stream};
use std::path::Path;
use std::process::{ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ordonnanz_client_core::connector::{OutboundConfig, connect_outbound, connect_outbound_udp};

use ordonnanz_client_core::{
    BoxFuture, DatagramHalves, DatagramReceiver, DatagramSender, OutboundError,
};
use ordonnanz_core::{Host, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;

const LIMIT: usize = 65536;
const DEADLINE: Duration = Duration::from_secs(12);

#[derive(serde::Serialize, serde::Deserialize)]
struct Dial {
    config: OutboundConfig,
    host: String,
    port: u16,
    udp: bool,
}

fn invalid() -> io::Error {
    io::Error::other("update worker unavailable")
}

/// The control socket is held for the lifetime of the generation, including draining flows.
pub(crate) struct Worker {
    directory: tempfile::TempDir,
    control: UnixStream,
    standby: std::sync::OnceLock<Arc<Worker>>,
    cookie: [u8; 32],
}

impl Worker {
    pub(crate) async fn launch(executable: &Path, version: &str) -> io::Result<Arc<Self>> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .prefix("ordn-")
            .tempdir_in("/tmp")?;

        let listener = Listener::bind(directory.path().join("flows"))?;
        let (parent, child) = Stream::pair()?;
        parent.set_nonblocking(true)?;
        let mut control = UnixStream::from_std(parent)?;
        let mut process = Command::new(executable)
            .arg("update-worker")
            .stdin(Stdio::from(OwnedFd::from(listener)))
            .stdout(Stdio::from(OwnedFd::from(child)))
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        tokio::spawn(async move {
            let _ = process.wait().await;
        });
        let mut cookie = [0; 32];
        getrandom::fill(&mut cookie).map_err(|_| invalid())?;
        control.write_u32(std::process::id()).await?;
        control.write_all(&cookie).await?;
        let banner = format!("ordonnanz-worker-1 {version}\n");
        if control.read_u16().await? as usize != banner.len() {
            return Err(invalid());
        }
        let mut reply = vec![0; banner.len()];
        tokio::time::timeout(DEADLINE, control.read_exact(&mut reply)).await??;
        if reply != banner.as_bytes() {
            return Err(invalid());
        }
        Ok(Arc::new(Self {
            directory,
            control,
            standby: std::sync::OnceLock::new(),
            cookie,
        }))
    }

    /// An exited process closes the private control socket. Only the same pinned
    /// connector policy may be used for recovery.
    fn alive(&self) -> bool {
        matches!(self.control.try_read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    }

    pub(crate) fn ready(&self) -> Option<&Self> {
        if self.alive() {
            Some(self)
        } else {
            self.standby
                .get()
                .filter(|worker| worker.alive())
                .map(Arc::as_ref)
        }
    }

    pub(crate) async fn open(
        &self,
        config: OutboundConfig,
        target: Target,
        udp: bool,
    ) -> io::Result<UnixStream> {
        let request = Dial {
            config,
            host: target.host.as_text(),
            port: target.port,
            udp,
        };
        let payload = serde_json::to_vec(&request)?;
        if payload.len() > LIMIT {
            return Err(invalid());
        }
        let mut socket = UnixStream::connect(self.directory.path().join("flows")).await?;
        let mut cookie = [0; 32];
        socket.read_exact(&mut cookie).await?;
        if cookie != self.cookie {
            return Err(invalid());
        }
        socket.write_u32(payload.len() as u32).await?;
        socket.write_all(&payload).await?;
        if socket.read_u8().await? != 1 {
            return Err(invalid());
        }
        Ok(socket)
    }
}

pub(crate) fn serve() -> ExitCode {
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| runtime.block_on(run()));
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn run() -> io::Result<()> {
    let listener = Listener::from(io::stdin().as_fd().try_clone_to_owned()?);
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let control = Stream::from(io::stdout().as_fd().try_clone_to_owned()?);
    control.set_nonblocking(true)?;
    let mut control = UnixStream::from_std(control)?;
    let mut cookie = [0; 32];
    let owner = control.read_u32().await?;
    control.read_exact(&mut cookie).await?;
    control
        .write_u16(concat!("ordonnanz-worker-1 ", env!("CARGO_PKG_VERSION"), "\n").len() as u16)
        .await?;
    control
        .write_all(concat!("ordonnanz-worker-1 ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())
        .await?;
    loop {
        tokio::select! {
            _ = control.read_u8() => return Ok(()),
            connection = listener.accept() => {
                let (socket, _) = connection?;
                if socket.peer_cred().ok().and_then(|cred| cred.pid()) != Some(owner as i32) { continue; }
                tokio::spawn(async move { let _ = relay(socket, cookie).await; });
            }
        }
    }
}

async fn relay(mut socket: UnixStream, cookie: [u8; 32]) -> Result<(), OutboundError> {
    socket.write_all(&cookie).await?;
    let size = socket.read_u32().await? as usize;
    if size > LIMIT {
        return Err(invalid().into());
    }
    let mut bytes = vec![0; size];
    socket.read_exact(&mut bytes).await?;
    let request: Dial = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let target = match request.host.parse() {
        Ok(address) => Target::from_ip(address, request.port),
        Err(_) => Target::new(Host::Domain(request.host), request.port),
    };
    if request.udp {
        let (mut tx, mut rx) =
            tokio::time::timeout(DEADLINE, connect_outbound_udp(&request.config, target))
                .await
                .map_err(|_| invalid())??
                .into_halves();
        socket.write_u8(1).await?;
        let (mut reader, mut writer) = socket.into_split();
        tokio::select! {
            result = async { loop { tx.send_datagram(&receive(&mut reader).await?).await?; } } => result,
            result = async { loop { send(&mut writer, &rx.recv_datagram().await?).await?; } } => result,
        }
    } else {
        let mut remote = tokio::time::timeout(DEADLINE, connect_outbound(&request.config, target))
            .await
            .map_err(|_| invalid())??;
        socket.write_u8(1).await?;
        tokio::io::copy_bidirectional(&mut socket, &mut remote).await?;
        Ok(())
    }
}

use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

async fn send(writer: &mut OwnedWriteHalf, data: &[u8]) -> io::Result<()> {
    writer
        .write_u16(u16::try_from(data.len()).map_err(|_| invalid())?)
        .await?;
    writer.write_all(data).await
}

async fn receive(reader: &mut OwnedReadHalf) -> io::Result<Vec<u8>> {
    let mut data = vec![0; reader.read_u16().await? as usize];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

struct Sender(OwnedWriteHalf);
struct Receiver(OwnedReadHalf);
impl DatagramSender for Sender {
    fn send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move { Ok(send(&mut self.0, payload).await?) })
    }
}
impl DatagramReceiver for Receiver {
    fn recv_datagram<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<u8>, OutboundError>> {
        Box::pin(async move { Ok(receive(&mut self.0).await?) })
    }
}

pub(crate) fn datagrams(socket: UnixStream) -> DatagramHalves {
    let (reader, writer) = socket.into_split();
    (Box::new(Sender(writer)), Box::new(Receiver(reader)))
}

use crate::tun_routing::RoutedFlowDialer;
use ordonnanz_client_core::handoff::FlowHandoff;

/// The outer selector preserves pre-update flows. The inner one drains temporary flows
/// independently, even when a pre-update connection is still open.
pub(crate) struct Coordinator {
    outer: Arc<FlowHandoff>,
    original: Arc<RoutedFlowDialer>,
    executable: std::path::PathBuf,
    canary: std::net::SocketAddr,
    outbound: OutboundConfig,
    runtime: tokio::runtime::Handle,
    pending: std::sync::Mutex<Option<(u64, Arc<FlowHandoff>)>>,
    #[cfg(test)]
    promoted: std::sync::OnceLock<std::sync::Weak<Worker>>,
}

impl Coordinator {
    pub(crate) fn new(
        outer: Arc<FlowHandoff>,
        original: Arc<RoutedFlowDialer>,
        executable: std::path::PathBuf,
        canary: std::net::SocketAddr,
        outbound: OutboundConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            outer,
            original,
            executable,
            canary,
            outbound,
            runtime: tokio::runtime::Handle::current(),
            pending: std::sync::Mutex::new(None),
            #[cfg(test)]
            promoted: std::sync::OnceLock::new(),
        })
    }

    async fn probe(
        worker: &Worker,
        outbound: OutboundConfig,
        canary: std::net::SocketAddr,
    ) -> Result<(), OutboundError> {
        let target = Target::from_ip(canary.ip(), canary.port());
        let mut stream = worker.open(outbound, target, false).await?;
        let mut payload = [b'Z'; 1400];
        payload[1399] = b'\n';
        stream.write_all(&payload).await?;
        let mut reply = [0; 1400];
        stream.read_exact(&mut reply).await?;
        if reply != payload {
            return Err(invalid().into());
        }
        Ok(())
    }

    /// Run only from the synchronous parent watcher, outside the tunnel runtime.
    pub(crate) fn transition(&self, action: &str) -> bool {
        let Ok(mut pending) = self.pending.try_lock() else {
            return false;
        };
        if action == "abort" {
            return pending
                .take()
                .is_some_and(|(id, _)| self.outer.rollback(id).is_ok());
        }
        let prepare = action == "prepare";
        if prepare != pending.is_none() {
            return false;
        }
        let version = if prepare {
            env!("CARGO_PKG_VERSION")
        } else {
            action
        };
        self.runtime.block_on(async {
            let Ok(Ok(worker)) =
                tokio::time::timeout(DEADLINE, Worker::launch(&self.executable, version)).await
            else {
                return false;
            };
            let candidate = Arc::new(self.original.generation(worker.clone()));
            let probe = |_| async {
                tokio::time::timeout(
                    DEADLINE,
                    Self::probe(&worker, self.outbound.clone(), self.canary),
                )
                .await
                .map_err(|_| invalid())?
            };
            if prepare {
                let _ = self.outer.retire_drained();
                let inner = Arc::new(FlowHandoff::new(candidate));
                let Ok(id) = self.outer.activate(inner.clone(), probe).await else {
                    return false;
                };
                *pending = Some((id, inner));
            } else {
                let Some((_, inner)) = pending.as_ref() else {
                    return false;
                };
                if inner.activate(candidate, probe).await.is_err() {
                    return false;
                }
                #[cfg(test)]
                let _ = self.promoted.set(Arc::downgrade(&worker));
                let inner = inner.clone();
                let outer = self.outer.clone();
                let executable = self.executable.clone();
                let version = version.to_owned();
                let outbound = self.outbound.clone();
                let canary = self.canary;
                tokio::spawn(async move {
                    while matches!(inner.retire_drained(), Ok(None)) {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    // Refresh only after both halves of every temporary association close.
                    let refresh = async {
                        let standby = Worker::launch(&executable, &version).await?;
                        Self::probe(&standby, outbound, canary).await?;
                        let _ = worker.standby.set(standby);
                        Ok::<_, OutboundError>(())
                    };
                    if !matches!(tokio::time::timeout(DEADLINE, refresh).await, Ok(Ok(()))) {
                        eprintln!("ordonnanzd: standby worker refresh failed");
                    }
                    while matches!(outer.retire_drained(), Ok(None)) {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                });
                *pending = None;
            }
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun_routing::DomainCache;
    use ordonnanz_client_core::{FlowDialer, OutboundIo, Runtime};
    use ordonnanz_dns::{Pipeline, PipelineConfig};
    use ordonnanz_route::Router;

    async fn echo(mut socket: tokio::net::TcpStream) {
        // Fixed IPv4 VLESS request with no addons, followed by TCP or framed UDP.
        let mut header = [0; 26];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 0);
        assert!(matches!(header[18], 1 | 2));
        socket.write_all(&[0, 0]).await.unwrap();
        let (mut read, mut write) = socket.into_split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    }

    async fn transfer(stream: &mut Box<dyn OutboundIo>, id: u8) {
        stream.write_all(&[id; 32]).await.unwrap();
        let mut bytes = [0; 32];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [id; 32]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires loopback and the sibling ordonnanzd binary"]
    async fn transports_survive_two_real_worker_launches() {
        exercise(false).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires an isolated network namespace with CAP_NET_ADMIN and /dev/net/tun"]
    async fn linux_tun_survives_worker_replacement() {
        exercise(true).await;
    }

    struct TestDns;
    impl ordonnanz_dns::Upstream for TestDns {
        fn query(
            &self,
            _: &ordonnanz_dns::Server,
            _: &ordonnanz_dns::Question,
        ) -> Result<ordonnanz_dns::UpstreamAnswer, ordonnanz_dns::DnsError> {
            Ok(ordonnanz_dns::UpstreamAnswer {
                addresses: vec!["192.0.2.1".parse().unwrap()],
                ttl: 30,
                cnames: vec![],
            })
        }
        fn bootstrap(&self, _: &str) -> Result<Vec<std::net::IpAddr>, ordonnanz_dns::DnsError> {
            Ok(vec![])
        }
    }

    async fn exercise(use_tun: bool) {
        let resolver = ordonnanz_client_core::dns_server::spawn_local_resolver(
            Pipeline::new(PipelineConfig {
                servers: vec![ordonnanz_dns::Server {
                    tag: "test".into(),
                    address: "127.0.0.1:1".into(),
                    detour: None,
                }],
                final_server: Some("test".into()),
                ..PipelineConfig::default()
            })
            .unwrap(),
            Arc::new(TestDns),
        )
        .unwrap();
        let server = std::net::SocketAddr::from(([127, 0, 0, 1], resolver.port()));
        let dns = |name| {
            tokio::task::spawn_blocking(move || {
                let answer = ordonnanz_client_core::probes::dns_query_a(
                    server,
                    name,
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(answer.answers, [std::net::Ipv4Addr::new(192, 0, 2, 1)]);
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(echo(socket));
            }
        });
        let config = OutboundConfig::Vless(ordonnanz_client_core::VlessOutboundConfig {
            server: "127.0.0.1".into(),
            port,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            flow: None,
            encryption: None,
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        });
        let runtime = Runtime::with_outbounds(
            Router::compile(&[], "proxy").unwrap(),
            Pipeline::new(PipelineConfig::default()).unwrap(),
            [("proxy".into(), config.clone())].into(),
        );
        let original = Arc::new(RoutedFlowDialer::new(
            Arc::new(runtime),
            Arc::new(DomainCache::default()),
            None,
        ));
        let outer = Arc::new(FlowHandoff::new(original.clone()));
        let path = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("ordonnanzd");
        let address: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
        let packages = tempfile::tempdir().unwrap();
        let installed = packages.path().join("ordonnanzd");
        std::fs::copy(&path, &installed).unwrap();
        let coordinator =
            Coordinator::new(outer.clone(), original, installed.clone(), address, config);
        #[cfg(target_os = "linux")]
        if use_tun {
            use ordonnanz_client_core::netstack::{NetstackConfig, run_flow_loop};
            let tun = ordonnanz_platform::linux::tun::LinuxTun::create("ordn-test", 1420).unwrap();
            for arguments in [
                ["address", "add", "10.0.0.1/24", "dev", "ordn-test"],
                ["route", "add", "192.0.2.1/32", "dev", "ordn-test"],
            ] {
                assert!(
                    Command::new("ip")
                        .args(arguments)
                        .status()
                        .await
                        .unwrap()
                        .success()
                );
            }
            tokio::spawn(run_flow_loop(tun, outer.clone(), NetstackConfig::default()));
        }
        let target = Target::from_ip(address.ip(), address.port());
        let dial = || async {
            if use_tun {
                Box::new(tokio::net::TcpStream::connect(address).await.unwrap())
                    as Box<dyn OutboundIo>
            } else {
                outer.dial(target.clone()).await.unwrap()
            }
        };
        let switch = |action: &'static str| {
            let session = coordinator.clone();
            tokio::task::spawn_blocking(move || session.transition(action))
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut first = dial().await;
            transfer(&mut first, 1).await;
            dns("first.example").await.unwrap();
            assert!(switch("prepare").await.unwrap());
            assert!(switch("abort").await.unwrap());
            transfer(&mut first, 9).await;
            assert!(switch("prepare").await.unwrap());
            let mut temporary = dial().await;
            let (mut tx, mut rx) = outer.open_datagram(target.clone()).await.unwrap();
            let udp = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
            if use_tun {
                udp.connect(address).await.unwrap();
                udp.send(b"before").await.unwrap();
                let mut buf = [0; 6];
                assert_eq!(udp.recv(&mut buf).await.unwrap(), 6);
                assert_eq!(&buf, b"before");
            }
            transfer(&mut temporary, 2).await;
            dns("temporary.example").await.unwrap();
            let replacement = packages.path().join("new");
            std::fs::copy(&path, &replacement).unwrap();
            std::fs::rename(replacement, &installed).unwrap();
            assert!(!switch("99.0.0").await.unwrap());
            transfer(&mut temporary, 3).await;
            assert!(switch(env!("CARGO_PKG_VERSION")).await.unwrap());
            let mut main = dial().await;
            transfer(&mut first, 4).await;
            transfer(&mut temporary, 5).await;
            transfer(&mut main, 6).await;
            dns("main.example").await.unwrap();
            if use_tun {
                udp.send(b"after").await.unwrap();
                let mut buf = [0; 5];
                assert_eq!(udp.recv(&mut buf).await.unwrap(), 5);
                assert_eq!(&buf, b"after");
            }
            tx.send_datagram(b"still routed").await.unwrap();
            assert_eq!(rx.recv_datagram().await.unwrap(), b"still routed");
            let promoted = coordinator.promoted.get().unwrap().upgrade().unwrap();
            assert!(promoted.standby.get().is_none());
            drop((tx, rx, temporary, udp));
            if !use_tun {
                while promoted.standby.get().is_none() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(promoted.standby.get().unwrap().alive());
                transfer(&mut main, 7).await;
            }
        })
        .await
        .unwrap();
    }
}
