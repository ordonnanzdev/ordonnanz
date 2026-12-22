//! Private local pipes. Check both process IDs before sending any connector data.
use super::*;
use std::os::windows::io::AsRawHandle;
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

pub(super) struct Channel {
    name: String,
    pid: u32,
    _control: tokio::process::ChildStdin,
    alive: Arc<std::sync::atomic::AtomicBool>,
}

fn name(id: u128) -> String {
    format!(r"\\.\pipe\ordonnanz-flow-{id:032x}")
}

impl Channel {
    pub(super) async fn connect(&self) -> io::Result<FlowStream> {
        loop {
            let client = match ClientOptions::new().open(&self.name) {
                Ok(client) => client,
                Err(error) if error.raw_os_error() == Some(231) => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut pid = 0;
            // SAFETY: the client owns the live handle and pid is a writable DWORD.
            if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) } == 0
                || pid != self.pid
            {
                return Err(invalid());
            }
            return Ok(client);
        }
    }
}

impl Worker {
    /// Start the first transport generation before the session owns network state.
    /// A long-lived session can reconnect after a different release was installed.
    pub(crate) async fn initial(executable: &Path) -> io::Result<(Arc<Self>, String)> {
        tokio::time::timeout(DEADLINE, async {
            let output = Command::new(executable)
                .arg("--version")
                .creation_flags(0x08000000)
                .kill_on_drop(true)
                .output()
                .await?;
            let version = std::str::from_utf8(&output.stdout)
                .ok()
                .and_then(|line| line.trim().strip_prefix("ordonnanzd "))
                .filter(|value| output.status.success() && !value.is_empty() && value.len() <= 54)
                .ok_or_else(invalid)?;
            let worker = Self::launch(executable, version).await?;
            Ok((worker, version.to_owned()))
        })
        .await
        .map_err(|_| invalid())?
    }

    #[cfg(test)]
    pub(super) fn process_liveness(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.pipe.alive.clone()
    }

    pub(super) fn alive(&self) -> bool {
        self.pipe.alive.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) async fn launch(executable: &Path, version: &str) -> io::Result<Arc<Self>> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| invalid())?;
        let id = u128::from_be_bytes(nonce);
        let mut cookie = [0; 32];
        getrandom::fill(&mut cookie).map_err(|_| invalid())?;
        let mut process = Command::new(executable)
            .arg("update-worker")
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let pid = process.id().ok_or_else(invalid)?;
        let mut control = process.stdin.take().ok_or_else(invalid)?;
        let mut reply = process.stdout.take().ok_or_else(invalid)?;
        control.write_u32(std::process::id()).await?;
        control.write_u128(id).await?;
        control.write_all(&cookie).await?;
        control.flush().await?;
        let banner = format!("ordonnanz-worker-1 {version}\n");
        let mut bytes = vec![0; banner.len()];
        reply.read_exact(&mut bytes).await?;
        if bytes != banner.as_bytes() {
            return Err(invalid());
        }
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = alive.clone();
        tokio::spawn(async move {
            let _ = process.wait().await;
            flag.store(false, std::sync::atomic::Ordering::Release);
        });
        Ok(Arc::new(Self {
            pipe: Channel {
                name: name(id),
                pid,
                _control: control,
                alive,
            },
            standby: std::sync::OnceLock::new(),
            cookie,
        }))
    }
}

pub(super) async fn run() -> io::Result<()> {
    let mut control = tokio::io::stdin();
    let owner = control.read_u32().await?;
    let path = name(control.read_u128().await?);
    let mut cookie = [0; 32];
    control.read_exact(&mut cookie).await?;
    let mut listener = ServerOptions::new()
        .reject_remote_clients(true)
        .first_pipe_instance(true)
        .create(&path)?;
    let mut reply = tokio::io::stdout();
    reply
        .write_all(concat!("ordonnanz-worker-1 ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())
        .await?;
    reply.flush().await?;
    let pool = XhttpPool::default();
    loop {
        tokio::select! {
            _ = control.read_u8() => return Ok(()),
            result = listener.connect() => result?,
        }
        let socket = listener;
        listener = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&path)?;
        let mut pid = 0;
        // SAFETY: socket remains connected and pid points to a live writable DWORD.
        if unsafe { GetNamedPipeClientProcessId(socket.as_raw_handle(), &mut pid) } != 0
            && pid == owner
        {
            let pool = pool.clone();
            tokio::spawn(async move {
                let _ = relay(socket, cookie, pool).await;
            });
        }
    }
}
