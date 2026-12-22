//! Single-instance activation for the desktop launcher.
//!
//! Invariants: the primary desktop process owns the owner-only `desktop.sock`
//! beside the control socket; a second launcher invocation sends `show` over that socket
//! and exits without spawning another daemon or window. Stale sockets or non-socket paths
//! are replaced safely. On non-Unix targets or an unusable runtime directory the process
//! falls back to a normal launch rather than blocking startup.

#[cfg(unix)]
mod imp {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const INSTANCE_SOCKET_NAME: &str = "desktop.sock";
    const REQUEST: &[u8] = b"show\n";

    /// Result of claiming the per-user activation socket.
    pub enum Launch {
        /// This process is the primary instance and owns the activation listener.
        Primary(ActivationListener),
        /// Another instance is already running and was asked to show its window.
        Secondary,
        /// The activation socket could not be used; continue as a normal launch.
        Unavailable,
    }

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
    pub fn socket_path(control_socket: &Path) -> PathBuf {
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

pub use imp::{Launch, claim, cleanup, socket_path};
