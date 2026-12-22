//! Process resource limits for long-lived local control-plane processes.
//!
//! Invariants: raising the open-file soft limit is best-effort and monotonic; the current
//! soft limit is never lowered and the requested soft limit never exceeds the kernel hard
//! limit.

/// Soft open-file limit raised for the daemon and desktop host.
///
/// It leaves room for the maximum configured connection count (up to 4096 flows, each with
/// outbound and proxy descriptors), control connections, probes and helper IPC.
pub const MIN_OPEN_FILE_LIMIT: u64 = 16_384;

/// Compute the new soft limit from the current soft and hard limits.
#[cfg(any(unix, test))]
fn open_file_limit_target(soft: u64, hard: u64) -> u64 {
    if soft >= MIN_OPEN_FILE_LIMIT {
        return soft;
    }
    MIN_OPEN_FILE_LIMIT.min(hard).max(soft)
}

/// Convert a platform limit value to `u64` without useless-conversion lints.
#[cfg(unix)]
fn to_u64<T: TryInto<u64>>(value: T) -> Option<u64> {
    value.try_into().ok()
}

/// Convert a `u64` target back to the platform limit type.
#[cfg(unix)]
fn from_u64<T: TryFrom<u64>>(value: u64) -> Option<T> {
    T::try_from(value).ok()
}

/// Read the current process soft and hard open-file limits.
#[cfg(unix)]
fn read_open_file_limit() -> Option<libc::rlimit> {
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the soft and hard limits into `current`, which is a live
    // writable value for the duration of the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) } != 0 {
        return None;
    }
    Some(current)
}

/// Raise the process soft open-file limit to at least [`MIN_OPEN_FILE_LIMIT`], capped by the
/// hard limit.
///
/// Returns the resulting soft limit, or `None` on platforms without `RLIMIT_NOFILE` or when
/// the kernel refuses the best-effort change.
#[cfg(unix)]
pub fn raise_open_file_limit() -> Option<u64> {
    let current = read_open_file_limit()?;
    let soft = to_u64(current.rlim_cur)?;
    let hard = to_u64(current.rlim_max)?;
    let target = open_file_limit_target(soft, hard);
    if target > soft {
        let desired = libc::rlimit {
            rlim_cur: from_u64(target)?,
            rlim_max: current.rlim_max,
        };
        // SAFETY: `desired` is a live rlimit whose soft limit does not exceed the existing
        // hard limit; setrlimit only raises the process soft limit.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &desired) } != 0 {
            return None;
        }
    }
    Some(target)
}

/// Raise the process soft open-file limit; unsupported on non-Unix targets.
#[cfg(not(unix))]
pub fn raise_open_file_limit() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_never_lowers_the_soft_limit_and_respects_the_hard_limit() {
        assert_eq!(open_file_limit_target(256, 122_880), MIN_OPEN_FILE_LIMIT);
        assert_eq!(open_file_limit_target(65_536, 122_880), 65_536);
        assert_eq!(open_file_limit_target(256, 1_024), 1_024);
        assert_eq!(open_file_limit_target(256, 256), 256);
        assert_eq!(open_file_limit_target(256, u64::MAX), MIN_OPEN_FILE_LIMIT);
    }

    #[cfg(unix)]
    #[test]
    fn raising_the_open_file_limit_succeeds_and_never_lowers_it() {
        let before = read_open_file_limit().expect("open-file limit");
        let soft = to_u64(before.rlim_cur).expect("soft limit");
        let hard = to_u64(before.rlim_max).expect("hard limit");
        let expected = open_file_limit_target(soft, hard);
        let raised = raise_open_file_limit().expect("raise open-file limit");
        assert!(raised >= soft);
        assert_eq!(raised, expected);
    }
}
