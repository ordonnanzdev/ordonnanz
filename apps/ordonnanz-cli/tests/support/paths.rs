//! Translate synthetic XDG inputs into native paths without reading host settings.

/// Supply an absolute drive prefix for Windows user paths. System defaults are fixed.
pub fn fixture_path(path: &str) -> String {
    if cfg!(windows)
        && path.starts_with('/')
        && !path.starts_with("/etc/")
        && !path.starts_with("/var/")
    {
        format!("C:{path}")
    } else {
        path.to_owned()
    }
}

/// Encode directory lists with the platform separator so drive letters stay intact.
pub fn fixture_value(key: &str, value: &str) -> String {
    if key == "XDG_CONFIG_DIRS" {
        return value
            .split(':')
            .map(fixture_path)
            .collect::<Vec<_>>()
            .join(if cfg!(windows) { ";" } else { ":" });
    }
    fixture_path(value)
}
