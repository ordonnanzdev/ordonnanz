//! Talking to `ordonnanz-helper` over a Unix socket, including descriptor passing.
//!
//! Frames are a four-byte big-endian length followed by the reply body. When a reply carries
//! a file descriptor, the body travels with `SCM_RIGHTS` ancillary data so the kernel
//! duplicates the descriptor into this process; the bytes themselves never carry it.
//!
//! Invariants: a received descriptor is owned exactly once and every extra descriptor the
//! kernel attached is closed, and a short, truncated or oversized frame is an error rather
//! than a partial read.

use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use ordonnanz_ipc::{Envelope, MAX_MESSAGE_BYTES, Reply, decode_reply, encode};

/// Connect to a helper socket.
///
/// # Errors
///
/// Returns the connect error when no helper is listening at the path.
pub fn connect(path: &str) -> io::Result<UnixStream> {
    UnixStream::connect(path)
}

/// Check for helper socket hangup without reading a reply or blocking.
#[cfg(target_os = "macos")]
pub fn peer_closed(stream: &UnixStream) -> bool {
    let mut descriptor = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor points to a single live pollfd for the borrowed Unix socket.
    let ready = unsafe { libc::poll(&mut descriptor, 1, 0) };
    ready > 0 && descriptor.revents & (libc::POLLHUP | libc::POLLERR) != 0
}

/// Send one request and read its reply, returning any descriptor the helper attached.
///
/// # Errors
///
/// Returns an I/O error for the socket, or an invalid-data error for a reply that is not a
/// valid message of this protocol.
pub fn request(
    stream: &mut UnixStream,
    envelope: &Envelope,
) -> io::Result<(Reply, Option<OwnedFd>)> {
    request_with_descriptor(stream, envelope, None)
}

/// Send one request with an optional descriptor in `SCM_RIGHTS` and read its reply.
///
/// # Errors
///
/// Returns an I/O error for the socket, or an invalid-data error for a reply that is not a
/// valid message of this protocol.
pub fn request_with_descriptor(
    stream: &mut UnixStream,
    envelope: &Envelope,
    descriptor: Option<RawFd>,
) -> io::Result<(Reply, Option<OwnedFd>)> {
    let body = encode(envelope).map_err(io::Error::other)?;
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    send_body(stream, &body, descriptor)?;
    stream.flush()?;

    let mut header = [0_u8; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("reply of {length} bytes exceeds the message limit"),
        ));
    }

    let mut body = vec![0_u8; length];
    let descriptor = receive_body(stream, &mut body)?;
    let reply = decode_reply(&body).map_err(io::Error::other)?;
    Ok((reply, descriptor))
}

/// Receive one framed request and any descriptor passed with `SCM_RIGHTS`.
///
/// Returns `Ok(None)` when the peer closed the connection before sending the frame header.
///
/// # Errors
///
/// Returns an I/O or invalid-data error for a truncated, oversized or malformed frame.
pub fn receive_message(stream: &UnixStream) -> io::Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
    let mut header = [0_u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        let mut reader: &UnixStream = stream;
        let read = reader.read(&mut header[filled..])?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed the connection mid-header",
            ));
        }
        filled += read;
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("request of {length} bytes exceeds the message limit"),
        ));
    }
    let mut body = vec![0_u8; length];
    let descriptor = if length == 0 {
        None
    } else {
        receive_body(stream, &mut body)?
    };
    Ok(Some((body, descriptor)))
}

/// Write one reply body, attaching `descriptor` when present.
///
/// # Errors
///
/// Returns an I/O error when the socket refuses the frame.
pub fn send_reply(
    stream: &mut UnixStream,
    body: &[u8],
    descriptor: Option<RawFd>,
) -> io::Result<()> {
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    send_body(stream, body, descriptor)
}

/// Send a buffer with an optional descriptor in `SCM_RIGHTS`.
pub(crate) fn send_body(
    stream: &UnixStream,
    body: &[u8],
    descriptor: Option<RawFd>,
) -> io::Result<()> {
    let iov = [IoSlice::new(body)];
    let attached: Vec<RawFd> = descriptor.into_iter().collect();
    let control: Vec<ControlMessage<'_>> = if attached.is_empty() {
        Vec::new()
    } else {
        vec![ControlMessage::ScmRights(&attached)]
    };

    let sent = sendmsg::<()>(stream.as_raw_fd(), &iov, &control, MsgFlags::empty(), None)
        .map_err(errno_to_io)?;
    if sent != body.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "sendmsg wrote fewer bytes than the frame",
        ));
    }
    Ok(())
}

/// Read `body.len()` bytes from a frame, returning a descriptor when the peer attached one.
pub(crate) fn receive_body(stream: &UnixStream, body: &mut [u8]) -> io::Result<Option<OwnedFd>> {
    let mut filled = 0;
    let mut descriptor: Option<OwnedFd> = None;

    while filled < body.len() {
        let mut control_buffer = nix::cmsg_space!([RawFd; 1]);
        let (received, attached, truncated) = {
            let mut iov = [IoSliceMut::new(&mut body[filled..])];
            let message = recvmsg::<()>(
                stream.as_raw_fd(),
                &mut iov,
                Some(&mut control_buffer[..]),
                MsgFlags::empty(),
            )
            .map_err(errno_to_io)?;

            let mut attached: Vec<OwnedFd> = Vec::new();
            for control in message.cmsgs().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed control message")
            })? {
                if let ControlMessageOwned::ScmRights(descriptors) = control {
                    for raw in descriptors {
                        if raw >= 0 {
                            // SAFETY: the kernel just installed this descriptor in our table.
                            attached.push(unsafe { OwnedFd::from_raw_fd(raw) });
                        }
                    }
                }
            }
            (
                message.bytes,
                attached,
                message.flags.contains(MsgFlags::MSG_CTRUNC),
            )
        };

        if truncated {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "descriptor list was truncated",
            ));
        }
        if received == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed the connection mid-frame",
            ));
        }
        filled += received;

        for owned in attached {
            if descriptor.is_none() {
                descriptor = Some(owned);
            }
            // Extra descriptors are dropped here, which closes them.
        }
    }

    Ok(descriptor)
}

fn errno_to_io(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_descriptor_survives_the_socket_pair() {
        let (left, right) = UnixStream::pair().expect("creates a socket pair");
        let path = std::env::temp_dir().join(format!("ordonnanz-fd-{}.tmp", std::process::id()));
        std::fs::write(&path, b"descriptor payload").expect("writes the file");
        let file = std::fs::File::open(&path).expect("opens the file");

        send_body(&left, b"hello", Some(file.as_raw_fd())).expect("sends");
        let mut body = [0_u8; 5];
        let received = receive_body(&right, &mut body)
            .expect("receives")
            .expect("has a descriptor");
        assert_eq!(&body, b"hello");

        let mut text = String::new();
        let mut received_file = std::fs::File::from(received);
        received_file
            .read_to_string(&mut text)
            .expect("reads through the received fd");
        assert_eq!(text, "descriptor payload");

        drop(received_file);
        drop(file);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_plain_message_has_no_descriptor() {
        let (left, right) = UnixStream::pair().expect("creates a socket pair");
        send_body(&left, b"plain", None).expect("sends");
        let mut body = [0_u8; 5];
        let received = receive_body(&right, &mut body).expect("receives");
        assert!(received.is_none());
        assert_eq!(&body, b"plain");
    }

    #[test]
    fn a_request_descriptor_reaches_receive_message() {
        use ordonnanz_ipc::{Request, Response, decode, encode_reply};

        let path =
            std::env::temp_dir().join(format!("ordonnanz-request-fd-{}.tmp", std::process::id()));
        std::fs::write(&path, b"request marker").expect("writes file");
        let file = std::fs::File::open(&path).expect("opens file");
        let (mut client, mut server) = UnixStream::pair().expect("creates a socket pair");
        let envelope = Envelope::new(3, Request::MarkSocket { mark: 4242 });
        let (reply, received) = std::thread::scope(|scope| {
            let sender = scope.spawn(|| {
                request_with_descriptor(&mut client, &envelope, Some(file.as_raw_fd()))
                    .expect("sends request")
                    .0
            });
            let (body, received) = receive_message(&server)
                .expect("receives request")
                .expect("has request frame");
            let decoded: Envelope = decode(&body, 0).expect("decodes request");
            assert_eq!(decoded, envelope);
            let encoded_reply = encode_reply(&Reply::new(3, Response::Ok)).expect("reply");
            send_reply(&mut server, &encoded_reply, None).expect("sends reply");
            let reply = sender.join().expect("sender thread");
            (reply, received.expect("carries descriptor"))
        });
        assert_eq!(reply.response, Response::Ok);
        let mut text = String::new();
        let mut received_file = std::fs::File::from(received);
        received_file
            .read_to_string(&mut text)
            .expect("reads through descriptor");
        assert_eq!(text, "request marker");
        let _ = std::fs::remove_file(path);
    }
}
