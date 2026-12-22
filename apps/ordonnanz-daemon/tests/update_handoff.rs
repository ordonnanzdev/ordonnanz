//! A synthetic two-process transfer across an outbound worker promotion and rollback.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ordonnanz_client_core::handoff::FlowHandoff;
use ordonnanz_client_core::{BoxFuture, FlowDialer, OutboundError, OutboundIo};
use ordonnanz_core::{Host, Target};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const MARKER_ENV: &str = "ORDONNANZ_UPDATE_WORKER_TEST_MARKER";
const TEST_TIMEOUT: Duration = Duration::from_secs(8);

#[test]
fn synthetic_worker_process() {
    let Ok(value) = std::env::var(MARKER_ENV) else {
        return;
    };
    let marker: u8 = value.parse().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    println!("UPDATE-WORKER-READY {}", listener.local_addr().unwrap());
    std::io::stdout().flush().unwrap();
    for mut stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let mut input = [0; 32];
            while let Ok(count) = stream.read(&mut input) {
                if count == 0 || stream.write_all(&[marker; 32][..count]).is_err() {
                    break;
                }
            }
        });
    }
}

struct TestProcess {
    child: Child,
}

impl Drop for TestProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl TestProcess {
    fn start(marker: u8) -> Result<(Self, Arc<dyn FlowDialer>), Box<dyn std::error::Error>> {
        let mut process = Self {
            child: Command::new(std::env::current_exe()?)
                .args(["--exact", "synthetic_worker_process", "--nocapture"])
                .env(MARKER_ENV, marker.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?,
        };
        let stdout = process
            .child
            .stdout
            .take()
            .ok_or("worker stdout unavailable")?;
        let (ready, result) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if let Some((_, address)) = line.split_once("UPDATE-WORKER-READY ") {
                    let _ = ready.send(address.parse::<SocketAddr>());
                    break;
                }
            }
        });
        let address = result.recv_timeout(TEST_TIMEOUT)??;
        assert!(address.ip().is_loopback());
        Ok((process, Arc::new(LocalFixtureDialer(address))))
    }
}

struct LocalFixtureDialer(SocketAddr);

impl FlowDialer for LocalFixtureDialer {
    fn dial(&self, _: Target) -> BoxFuture<'static, Result<Box<dyn OutboundIo>, OutboundError>> {
        let address = self.0;
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(address).await?;
            Ok(Box::new(stream) as Box<dyn OutboundIo>)
        })
    }
}

fn target() -> Target {
    Target::new(Host::Domain("synthetic.example".to_string()), 443)
}

async fn transfer(stream: &mut Box<dyn OutboundIo>, marker: u8) -> std::io::Result<()> {
    stream.write_all(&[0x41; 32]).await?;
    let mut reply = [0; 32];
    stream.read_exact(&mut reply).await?;
    if reply != [marker; 32] {
        return Err(std::io::Error::other(
            "transfer reached the wrong generation",
        ));
    }
    Ok(())
}

#[tokio::test]
async fn promotion_and_rollback_preserve_transfers_owned_by_separate_processes()
-> Result<(), Box<dyn std::error::Error>> {
    let (_old_process, old) = TestProcess::start(1)?;
    let (_temporary_process, temporary) = TestProcess::start(2)?;
    tokio::time::timeout(TEST_TIMEOUT, async {
        let handoff = FlowHandoff::new(old);
        let mut original = handoff.dial(target()).await.unwrap();
        transfer(&mut original, 1).await.unwrap();
        let generation = handoff
            .activate(temporary, |candidate| async move {
                let mut probe = candidate.dial(target()).await?;
                transfer(&mut probe, 2).await?;
                Ok(())
            })
            .await
            .unwrap();
        let mut during_update = handoff.dial(target()).await.unwrap();
        transfer(&mut original, 1).await.unwrap();
        transfer(&mut during_update, 2).await.unwrap();

        assert_eq!(handoff.retire_drained().unwrap(), None);
        handoff.rollback(generation).unwrap();
        let mut after_rollback = handoff.dial(target()).await.unwrap();
        transfer(&mut after_rollback, 1).await.unwrap();
        transfer(&mut during_update, 2).await.unwrap();
        drop(during_update);
        assert_eq!(handoff.retire_drained().unwrap(), Some(generation));
    })
    .await?;
    Ok(())
}
