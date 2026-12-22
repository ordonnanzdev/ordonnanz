//! Safe-ish Rust wrapper around the macOS XPC client shim in `macos/NeXpc.swift`.
//! Only compiled on macOS; the daemon uses it to connect to the provider's named Mach
//! service and exchange bounded IPC frames.

use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};

/// Result of one bounded XPC frame receive.
#[derive(Debug)]
pub(crate) enum XpcReceive {
    /// A complete frame was copied into the caller buffer.
    Frame(usize),
    /// No frame arrived before the timeout.
    Timeout,
    /// The provider closed the connection cleanly.
    Closed,
    /// The connection failed or delivered a malformed frame.
    Error(String),
}

unsafe extern "C" {
    fn ordonnanz_xpc_open(
        service: *const c_char,
        error_buffer: *mut c_char,
        error_capacity: c_int,
    ) -> *mut c_void;
    fn ordonnanz_xpc_send(
        handle: *mut c_void,
        bytes: *const u8,
        length: usize,
        error_buffer: *mut c_char,
        error_capacity: c_int,
    ) -> c_int;
    fn ordonnanz_xpc_recv(
        handle: *mut c_void,
        buffer: *mut u8,
        capacity: usize,
        timeout_milliseconds: i32,
        error_buffer: *mut c_char,
        error_capacity: c_int,
    ) -> c_int;
    fn ordonnanz_xpc_close(handle: *mut c_void);
}

fn decode_error(buffer: &[c_char]) -> String {
    let bytes: Vec<u8> = buffer
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    if bytes.is_empty() {
        "Network Extension XPC operation failed".to_string()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// One XPC connection to the provider's named Mach service.
pub(crate) struct XpcConnection {
    handle: *mut c_void,
}

// SAFETY: the Swift shim synchronizes queued frames with an NSCondition and XPC
// connection calls are documented thread-safe; Rust may send from the async writer
// while a dedicated reader thread receives on the same connection.
unsafe impl Send for XpcConnection {}
// SAFETY: XpcConnection only exposes methods that call thread-safe XPC/shim operations
// and never mutates its raw handle; Drop runs only when the final reference is gone.
unsafe impl Sync for XpcConnection {}

impl XpcConnection {
    /// Open an XPC connection to `service`.
    ///
    /// # Errors
    ///
    /// Returns an error when the service name is invalid or the shim cannot allocate a
    /// connection.
    pub(crate) fn open(service: &str) -> Result<Self, String> {
        let service =
            CString::new(service).map_err(|_| "XPC service name contains NUL".to_string())?;
        let mut error = [0 as c_char; 512];
        // SAFETY: the C string is NUL-terminated and the error buffer is valid for its
        // declared length; the shim writes at most that many bytes.
        let handle = unsafe {
            ordonnanz_xpc_open(service.as_ptr(), error.as_mut_ptr(), error.len() as c_int)
        };
        if handle.is_null() {
            Err(decode_error(&error))
        } else {
            Ok(Self { handle })
        }
    }

    /// Send one complete framed IPC message.
    ///
    /// # Errors
    ///
    /// Returns an error when the frame is empty or XPC rejects the message.
    pub(crate) fn send(&self, frame: &[u8]) -> Result<(), String> {
        if frame.is_empty() {
            return Err("cannot send an empty XPC frame".to_string());
        }
        let mut error = [0 as c_char; 512];
        // SAFETY: handle is valid until Drop, frame points to frame.len() readable bytes,
        // and the error buffer is valid for its declared capacity.
        let status = unsafe {
            ordonnanz_xpc_send(
                self.handle,
                frame.as_ptr(),
                frame.len(),
                error.as_mut_ptr(),
                error.len() as c_int,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Receive one framed IPC message into `buffer`, waiting up to `timeout_ms`.
    pub(crate) fn receive(&self, buffer: &mut [u8], timeout_ms: i32) -> XpcReceive {
        let mut error = [0 as c_char; 512];
        // SAFETY: handle is valid until Drop, buffer is writable for buffer.len() bytes,
        // and the error buffer is valid for its declared capacity.
        let status = unsafe {
            ordonnanz_xpc_recv(
                self.handle,
                buffer.as_mut_ptr(),
                buffer.len(),
                timeout_ms,
                error.as_mut_ptr(),
                error.len() as c_int,
            )
        };
        if status > 0 {
            match usize::try_from(status) {
                Ok(length) if length <= buffer.len() => XpcReceive::Frame(length),
                _ => XpcReceive::Error("XPC frame length exceeds receive buffer".to_string()),
            }
        } else if status == 0 {
            XpcReceive::Closed
        } else if status == -2 {
            XpcReceive::Timeout
        } else {
            XpcReceive::Error(decode_error(&error))
        }
    }
}

impl Drop for XpcConnection {
    fn drop(&mut self) {
        // SAFETY: handle came from ordonnanz_xpc_open and is released exactly once here.
        unsafe { ordonnanz_xpc_close(self.handle) }
    }
}
