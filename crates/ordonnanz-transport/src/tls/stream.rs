//! TLS 1.3 application-data stream over a raw transport.
//!
//! `TlsClientStream` owns the encrypted direction state after the handshake: reads decrypt
//! records and expose application data through `AsyncRead`, writes chunk plaintext into
//! records through `AsyncWrite`, and `poll_shutdown` sends an encrypted `close_notify`.
//! Post-handshake `NewSessionTicket` messages are ignored (no resumption is supported);
//! `KeyUpdate` is refused rather than silently ignoring a key rotation. A TCP EOF without a
//! `close_notify` is reported as truncation.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::TlsError;
use super::keys::{MAX_CIPHERTEXT_LEN, MAX_PLAINTEXT_LEN, TrafficKeys};

const RECORD_CCS: u8 = 0x14;
const RECORD_ALERT: u8 = 0x15;
const RECORD_HANDSHAKE: u8 = 0x16;
const RECORD_APPLICATION_DATA: u8 = 0x17;

const MESSAGE_NEW_SESSION_TICKET: u8 = 4;
const MESSAGE_KEY_UPDATE: u8 = 24;

/// An established TLS 1.3 connection.
pub struct TlsClientStream<S> {
    inner: S,
    read_cipher: TrafficKeys,
    write_cipher: TrafficKeys,
    read_raw: Vec<u8>,
    read_buffer: Vec<u8>,
    read_position: usize,
    read_eof: bool,
    write_pending: Vec<u8>,
    write_offset: usize,
    close_notify_sent: bool,
    write_closed: bool,
    server_side: bool,
}

impl<S> TlsClientStream<S> {
    pub(crate) fn new(inner: S, read_cipher: TrafficKeys, write_cipher: TrafficKeys) -> Self {
        Self {
            inner,
            read_cipher,
            write_cipher,
            read_raw: Vec::new(),
            read_buffer: Vec::new(),
            read_position: 0,
            read_eof: false,
            write_pending: Vec::new(),
            write_offset: 0,
            close_notify_sent: false,
            write_closed: false,
            server_side: false,
        }
    }

    pub(super) fn new_server(
        inner: S,
        read_cipher: TrafficKeys,
        write_cipher: TrafficKeys,
    ) -> Self {
        let mut stream = Self::new(inner, read_cipher, write_cipher);
        stream.server_side = true;
        stream
    }

    /// Borrow the underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Consume the TLS wrapper and return the underlying transport.
    ///
    /// Callers must not reuse the transport for TLS unless they discard the stream state.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Whether a `close_notify` alert has been received from the peer.
    pub fn is_eof(&self) -> bool {
        self.read_eof
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsClientStream<S> {
    fn process_record(&mut self, kind: u8, payload: &[u8]) -> Result<(), TlsError> {
        match kind {
            RECORD_CCS | RECORD_ALERT if self.server_side => Err(TlsError::Record(
                "unexpected plaintext record on an established TLS server stream".into(),
            )),
            RECORD_CCS => Ok(()),
            RECORD_ALERT => {
                let alert = alert_from_payload(payload)?;
                if let TlsError::Closed = alert {
                    self.read_eof = true;
                    Ok(())
                } else {
                    Err(alert)
                }
            }
            RECORD_APPLICATION_DATA => {
                let (inner_type, content) = self.read_cipher.decrypt_record(kind, payload)?;
                match inner_type {
                    RECORD_APPLICATION_DATA => {
                        if !content.is_empty() {
                            self.read_buffer.extend_from_slice(&content);
                        }
                        Ok(())
                    }
                    RECORD_ALERT => match alert_from_payload(&content)? {
                        TlsError::Closed => {
                            self.read_eof = true;
                            Ok(())
                        }
                        other => Err(other),
                    },
                    RECORD_HANDSHAKE if !self.server_side => handle_post_handshake(&content),
                    RECORD_HANDSHAKE => Err(TlsError::Unsupported(
                        "post-handshake messages from a TLS client are disabled".into(),
                    )),
                    other => Err(TlsError::Record(format!(
                        "unexpected inner TLS content type {other:#x}"
                    ))),
                }
            }
            RECORD_HANDSHAKE => Err(TlsError::Record(
                "unexpected plaintext handshake record after handshake".to_string(),
            )),
            other => Err(TlsError::Record(format!(
                "unexpected TLS record type {other:#x}"
            ))),
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_pending.len() {
            let offset = self.write_offset;
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_pending[offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_pending.clear();
                    self.write_offset = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.write_pending.clear();
                    self.write_offset = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS transport accepted no bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.write_offset += written;
                }
            }
        }
        self.write_pending.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_position < this.read_buffer.len() {
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let available = &this.read_buffer[this.read_position..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                this.read_position += take;
                if this.read_position == this.read_buffer.len() {
                    this.read_buffer.clear();
                    this.read_position = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if this.read_raw.len() >= 5 {
                let kind = this.read_raw[0];
                let version = u16::from_be_bytes([this.read_raw[1], this.read_raw[2]]);
                let length = usize::from(u16::from_be_bytes([this.read_raw[3], this.read_raw[4]]));
                if length > MAX_CIPHERTEXT_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS record length {length} exceeds the maximum"),
                    )));
                }
                if version >> 8 != 0x03 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsupported TLS record version {version:#06x}"),
                    )));
                }
                if this.read_raw.len() >= 5 + length {
                    let payload = this.read_raw[5..5 + length].to_vec();
                    this.read_raw.drain(..5 + length);
                    if let Err(error) = this.process_record(kind, &payload) {
                        return Poll::Ready(Err(tls_io_error(error)));
                    }
                    continue;
                }
            }
            let mut temp = [0_u8; 4096];
            let mut read_buf = ReadBuf::new(&mut temp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed the connection without close_notify",
                        )));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream is shut down",
            )));
        }
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_PLAINTEXT_LEN);
        let record = match this
            .write_cipher
            .encrypt_record(RECORD_APPLICATION_DATA, &buf[..take])
        {
            Ok(record) => record,
            Err(error) => return Poll::Ready(Err(tls_io_error(error))),
        };
        this.write_pending = record;
        this.write_offset = 0;
        // The record is buffered now, so these plaintext bytes are accepted even if the
        // socket write stays pending; poll_write/poll_flush will retry the buffer.
        if let Poll::Ready(Err(error)) = this.poll_flush_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_notify_sent {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let alert = match this.write_cipher.encrypt_record(RECORD_ALERT, &[1, 0]) {
                Ok(record) => record,
                Err(error) => return Poll::Ready(Err(tls_io_error(error))),
            };
            this.write_pending = alert;
            this.write_offset = 0;
            this.close_notify_sent = true;
            this.write_closed = true;
        }
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}

fn alert_from_payload(payload: &[u8]) -> Result<TlsError, TlsError> {
    if payload.len() != 2 {
        return Err(TlsError::Record(
            "TLS alert record must be exactly two bytes".to_string(),
        ));
    }
    if payload[1] == 0 {
        return Ok(TlsError::Closed);
    }
    Ok(TlsError::Alert {
        level: payload[0],
        description: payload[1],
    })
}

fn handle_post_handshake(content: &[u8]) -> Result<(), TlsError> {
    let mut offset = 0;
    while offset < content.len() {
        if content.len() - offset < 4 {
            return Err(TlsError::Malformed(
                "truncated post-handshake message".to_string(),
            ));
        }
        let kind = content[offset];
        let length = usize::from(content[offset + 1]) << 16
            | usize::from(content[offset + 2]) << 8
            | usize::from(content[offset + 3]);
        let total = 4 + length;
        if content.len() - offset < total {
            return Err(TlsError::Malformed(
                "fragmented post-handshake message is not supported".to_string(),
            ));
        }
        match kind {
            MESSAGE_NEW_SESSION_TICKET => {
                // Resumption is not implemented; the ticket is simply ignored.
            }
            MESSAGE_KEY_UPDATE => {
                return Err(TlsError::Unsupported(
                    "TLS KeyUpdate is not supported".to_string(),
                ));
            }
            other => {
                return Err(TlsError::Malformed(format!(
                    "unexpected post-handshake message type {other}"
                )));
            }
        }
        offset += total;
    }
    Ok(())
}

pub(crate) fn tls_io_error(error: TlsError) -> io::Error {
    match error {
        TlsError::Io(io_error) => io_error,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}
