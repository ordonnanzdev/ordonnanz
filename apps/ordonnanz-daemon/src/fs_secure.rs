//! Private local file and directory helpers shared by the daemon.
//!
//! On Unix the daemon restricts its state/profile directories to `0700` and creates new files
//! with mode `0600`. On Windows files inherit the per-user profile directory ACL and the
//! helper only applies the create-new write flags; no Unix permission calls are compiled
//! there.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Best-effort restriction of a private daemon directory to the current user.
pub(crate) fn restrict_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Create a new private file, failing when the path already exists.
///
/// # Errors
///
/// Returns the standard I/O error from [`OpenOptions::open`], including
/// [`io::ErrorKind::AlreadyExists`] when the path exists.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}
