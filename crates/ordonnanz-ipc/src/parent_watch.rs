//! Private parent pipe protocol for the app-managed daemon.
//!
//! EOF requests cleanup until the watcher has accepted an explicit detach command.
//! The acknowledged command commits detachment only if the reply can be written.

use std::io::{BufRead, Read as _, Write};

/// Request graceful detachment from an older daemon.
pub const LEGACY_KEEP: &[u8] = b"keep\n";

/// Request detachment and a reply before the parent closes its pipe.
pub const DETACH_REQUEST: &[u8] = b"keep-and-ack\n";

/// Reply authorizing the parent to close its pipe.
pub const DETACH_ACK: &[u8; 5] = b"kept\n";

/// Why the watcher stopped reading from the parent.
#[derive(Debug, PartialEq, Eq)]
pub enum ParentWatchEnd {
    /// The daemon may continue running independently.
    Detached,
    /// The parent disappeared before detaching, so the daemon must clean up.
    Closed,
}

/// Read parent commands until the daemon can detach or must clean up.
pub fn watch_parent(reader: impl BufRead, reply: impl Write) -> ParentWatchEnd {
    watch_updates(reader, reply, |_| false)
}

/// Handle bounded worker transitions on the private parent pipe. When a parent crashes
/// during installation the daemon keeps its current working tunnel alive.
pub fn watch_updates(
    mut reader: impl BufRead,
    mut reply: impl Write,
    mut transition: impl FnMut(&str) -> bool,
) -> ParentWatchEnd {
    let mut updating = false;
    const LIMIT: u64 = 64;
    let mut line = Vec::new();
    let mut discard = false;
    loop {
        line.clear();
        let Ok(count) = reader.by_ref().take(LIMIT).read_until(b'\n', &mut line) else {
            return if updating {
                ParentWatchEnd::Detached
            } else {
                ParentWatchEnd::Closed
            };
        };
        if count == 0 {
            return if updating {
                ParentWatchEnd::Detached
            } else {
                ParentWatchEnd::Closed
            };
        }
        let continued = count as u64 == LIMIT && !line.ends_with(b"\n");
        if discard || continued {
            discard = continued;
            continue;
        }
        if let Some(action) = std::str::from_utf8(&line)
            .ok()
            .and_then(|line| line.strip_prefix("update "))
            .and_then(|line| line.strip_suffix('\n'))
        {
            // Only the coordinator knows whether a prepared transaction expired.
            // It rejects duplicate prepares while an installation is still pending.
            let valid = action == "prepare"
                || (updating
                    && (action == "abort"
                        || (action.starts_with(|c: char| c.is_ascii_digit())
                            && action
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)))));
            let ok = valid && transition(action);
            if ok {
                updating = action != "abort";
            }
            let response = if ok { b"ok\n" } else { b"no\n" };
            if reply
                .write_all(response)
                .and_then(|()| reply.flush())
                .is_err()
                && updating
            {
                return ParentWatchEnd::Detached;
            }
        } else if line == DETACH_REQUEST {
            if reply
                .write_all(DETACH_ACK)
                .and_then(|()| reply.flush())
                .is_ok()
            {
                return ParentWatchEnd::Detached;
            }
        } else if std::str::from_utf8(&line).is_ok_and(|text| text.trim() == "keep") {
            return ParentWatchEnd::Detached;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn only_a_prepared_owner_survives_an_installer_crash() {
        let mut reply = Vec::new();
        let commands = b"update 2.0.0\nupdate prepare\nupdate /bad\nupdate 2.0.0\n";
        assert_eq!(
            watch_updates(commands.as_slice(), &mut reply, |_| true),
            ParentWatchEnd::Detached
        );
        assert_eq!(reply, b"no\nok\nno\nok\n");
        assert_eq!(
            watch_updates(
                b"update prepare\nupdate abort\n".as_slice(),
                io::sink(),
                |_| true
            ),
            ParentWatchEnd::Closed
        );
    }

    #[test]
    fn expired_update_can_be_prepared_again_on_the_same_pipe() {
        let mut reply = Vec::new();
        let commands =
            b"update prepare\nupdate 1.0.0\nupdate abort\nupdate prepare\nupdate abort\n";
        // The coordinator already rolled back by the time the first installer returned.
        let mut results = [true, false, false, true, true].into_iter();
        let end = watch_updates(commands.as_slice(), &mut reply, |_| results.next().unwrap());
        assert_eq!(reply, b"ok\nno\nno\nok\nok\n");
        assert_eq!(end, ParentWatchEnd::Closed);
    }

    #[test]
    fn acknowledged_detach_sends_the_reply_and_survives_eof() {
        let mut reply = Vec::new();
        assert_eq!(
            watch_parent(DETACH_REQUEST, &mut reply),
            ParentWatchEnd::Detached
        );
        assert_eq!(reply, DETACH_ACK);
    }

    #[test]
    fn failed_acknowledgement_preserves_parent_watch() {
        struct ClosedPipe;
        impl Write for ClosedPipe {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            watch_parent(DETACH_REQUEST, ClosedPipe),
            ParentWatchEnd::Closed
        );
        assert_eq!(
            watch_parent(b"keep-and-ack\nkeep\n".as_slice(), ClosedPipe),
            ParentWatchEnd::Detached
        );
    }

    #[test]
    fn partial_and_oversized_commands_cannot_detach() {
        let mut oversized = vec![b'x'; 64];
        oversized.extend_from_slice(DETACH_REQUEST);
        assert_eq!(
            watch_parent(oversized.as_slice(), io::sink()),
            ParentWatchEnd::Closed
        );
        assert_eq!(
            watch_parent(b"keep-and-ack".as_slice(), io::sink()),
            ParentWatchEnd::Closed
        );
        assert_eq!(
            watch_parent(LEGACY_KEEP, io::sink()),
            ParentWatchEnd::Detached
        );
    }
}
