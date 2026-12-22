//! Single-instance activation for the desktop launcher.
//!
//! A second launch signals the primary to show its window before it starts a core or
//! webview. Unix uses an owner-only socket beside the control socket. Windows uses an
//! auto-reset event in the interactive session. Unavailable activation allows normal startup.

/// Result of claiming desktop activation for the configured core.
pub enum Launch {
    /// This process owns the activation listener.
    Primary(ActivationListener),
    /// The existing desktop was notified and this launcher can exit.
    Secondary,
    /// Activation was unavailable and the launcher can start normally.
    Unavailable,
}

#[cfg(unix)]
mod imp {
    use super::Launch;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const INSTANCE_SOCKET_NAME: &str = "desktop.sock";
    const REQUEST: &[u8] = b"show\n";

    /// Bound activation socket owned by the primary desktop process.
    pub struct ActivationListener {
        listener: UnixListener,
    }

    impl ActivationListener {
        /// Start accepting activation requests and call `show` for each one.
        pub fn spawn<F>(self, show: F)
        where
            F: Fn() + Send + 'static,
        {
            let _ = std::thread::Builder::new()
                .name("ordonnanz-desktop-activation".to_string())
                .spawn(move || {
                    for stream in self.listener.incoming() {
                        let Ok(mut stream) = stream else {
                            continue;
                        };
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buffer = [0_u8; 64];
                        let read = stream.read(&mut buffer).unwrap_or(0);
                        if std::str::from_utf8(&buffer[..read])
                            .map(str::trim)
                            .is_ok_and(|request| request == "show")
                        {
                            show();
                        }
                    }
                });
        }
    }

    /// Resolve the activation socket path next to the control socket.
    pub fn endpoint(control_socket: &Path) -> PathBuf {
        control_socket
            .parent()
            .map(|parent| parent.join(INSTANCE_SOCKET_NAME))
            .unwrap_or_else(|| PathBuf::from(INSTANCE_SOCKET_NAME))
    }

    /// Claim the activation socket or notify an already running primary instance.
    pub fn claim(socket: &Path) -> Launch {
        if socket.exists() {
            if notify_primary(socket) {
                return Launch::Secondary;
            }
            let _ = std::fs::remove_file(socket);
        }
        if let Some(parent) = socket.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        match UnixListener::bind(socket) {
            Ok(listener) => {
                let _ = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600));
                Launch::Primary(ActivationListener { listener })
            }
            Err(_) if notify_primary(socket) => Launch::Secondary,
            Err(error) => {
                eprintln!(
                    "ordonnanz-desktop: activation socket unavailable at {}: {error}",
                    socket.display()
                );
                Launch::Unavailable
            }
        }
    }

    /// Remove the activation socket path during orderly primary exit.
    pub fn cleanup(socket: &Path) {
        let _ = std::fs::remove_file(socket);
    }

    fn notify_primary(socket: &Path) -> bool {
        let Ok(mut stream) = UnixStream::connect(socket) else {
            return false;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        stream
            .write_all(REQUEST)
            .and_then(|()| stream.flush())
            .is_ok()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::mpsc;

        fn temp_socket(name: &str) -> (PathBuf, PathBuf) {
            let directory = std::env::temp_dir().join(format!("od-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).expect("temp dir");
            let socket = directory.join(INSTANCE_SOCKET_NAME);
            (directory, socket)
        }

        #[test]
        fn second_launch_notifies_the_primary_and_exits_without_claiming() {
            let (directory, socket) = temp_socket("notify");
            let Launch::Primary(listener) = claim(&socket) else {
                panic!("first claim must own the socket");
            };
            let mode = std::fs::metadata(&socket)
                .expect("socket metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let (shown_tx, shown_rx) = mpsc::channel();
            listener.spawn(move || {
                let _ = shown_tx.send(());
            });
            assert!(matches!(claim(&socket), Launch::Secondary));
            shown_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("primary receives show");
            cleanup(&socket);
            let _ = std::fs::remove_dir_all(directory);
        }

        #[test]
        fn stale_non_socket_path_is_replaced_and_cleanup_removes_it() {
            let (directory, socket) = temp_socket("stale");
            std::fs::write(&socket, b"stale").expect("stale file");
            let Launch::Primary(_listener) = claim(&socket) else {
                panic!("stale path must be replaced");
            };
            cleanup(&socket);
            assert!(!socket.exists());
            let _ = std::fs::remove_dir_all(directory);
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::Launch;
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::path::{Path, PathBuf};
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
    };
    use windows::core::PCWSTR;

    /// Keeps the activation event alive until the desktop process exits.
    pub struct ActivationListener(OwnedHandle);

    impl ActivationListener {
        fn wait(&self, timeout_ms: u32) -> bool {
            // SAFETY: the owned event handle remains valid throughout the wait.
            (unsafe { WaitForSingleObject(HANDLE(self.0.as_raw_handle()), timeout_ms) })
                == WAIT_OBJECT_0
        }

        /// Wait for launcher activations without polling or starting a subprocess.
        pub fn spawn<F>(self, show: F)
        where
            F: Fn() + Send + 'static,
        {
            let _ = std::thread::Builder::new()
                .name("ordonnanz-desktop-activation".to_string())
                .spawn(move || {
                    while self.wait(INFINITE) {
                        show();
                    }
                });
        }
    }

    /// Keep separate control endpoints isolated within the interactive Windows session.
    pub fn endpoint(control_pipe: &Path) -> PathBuf {
        let mut hash = DefaultHasher::new();
        control_pipe
            .as_os_str()
            .to_ascii_lowercase()
            .hash(&mut hash);
        PathBuf::from(format!(r"Local\OrdonnanzDesktop-{:016x}", hash.finish()))
    }

    /// Create the activation event or signal the desktop that already owns it.
    pub fn claim(endpoint: &Path) -> Launch {
        let name: Vec<_> = endpoint.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the event name is a live NUL-terminated UTF-16 string. Default
        // security attributes use the caller's DACL and make the handle non-inheritable.
        let Ok(raw) = (unsafe { CreateEventW(None, false, false, PCWSTR(name.as_ptr())) }) else {
            return Launch::Unavailable;
        };
        // SAFETY: read the status of the immediately preceding CreateEventW call.
        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        // SAFETY: the successful call returned a new owned handle, even for an existing event.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw.0) };
        if already_exists {
            // SAFETY: the handle refers to the same live event and was opened with event access.
            let _ = unsafe { SetEvent(HANDLE(handle.as_raw_handle())) };
            Launch::Secondary
        } else {
            Launch::Primary(ActivationListener(handle))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn repeated_launches_signal_the_primary_without_creating_another_listener() {
            let scoped_pipe =
                PathBuf::from(format!("ordonnanz-instance-test-{}", std::process::id()));
            let name = endpoint(&scoped_pipe);
            let Launch::Primary(primary) = claim(&name) else {
                panic!("first launch must own the event");
            };
            assert!(!primary.wait(0));
            for _ in 0..10 {
                assert!(matches!(claim(&name), Launch::Secondary));
            }
            assert!(primary.wait(1000));
            assert!(!primary.wait(0));
            drop(primary);
            assert!(matches!(claim(&name), Launch::Primary(_)));
        }
    }
}

#[cfg(unix)]
pub use imp::cleanup;
pub use imp::{ActivationListener, claim, endpoint};
