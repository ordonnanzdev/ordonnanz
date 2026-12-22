//! Bounded application records with authenticated headers and resumable I/O.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{Cipher, TAG, invalid};

const HEADER: [u8; 3] = [23, 3, 3];
const MAX_WRITE: usize = 8192;
const MAX_RECORD: usize = 16640;

/// An authenticated, full-duplex VLESS Encryption byte stream.
pub struct EncryptedStream<S> {
    io: S,
    send: Cipher,
    receive: Cipher,
    incoming: Vec<u8>,
    filled: usize,
    plaintext: Vec<u8>,
    consumed: usize,
    outgoing: Vec<u8>,
    written: usize,
    receive_failed: bool,
    send_failed: bool,
}

impl<S> EncryptedStream<S> {
    pub(super) fn new(io: S, send: Cipher, receive: Cipher) -> Self {
        Self {
            io,
            send,
            receive,
            incoming: vec![0; 5],
            filled: 0,
            plaintext: Vec::new(),
            consumed: 0,
            outgoing: Vec::new(),
            written: 0,
            receive_failed: false,
            send_failed: false,
        }
    }
}

impl<S: AsyncRead + Unpin> EncryptedStream<S> {
    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            let mut buffer = ReadBuf::new(&mut self.incoming[self.filled..]);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                if self.filled == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
            }
            self.filled += buffer.filled().len();
            if self.filled < self.incoming.len() {
                continue;
            }
            if self.incoming.len() == 5 {
                let size = usize::from(u16::from_be_bytes([self.incoming[3], self.incoming[4]]));
                if self.incoming[..3] != HEADER || !(TAG + 1..=MAX_RECORD).contains(&size) {
                    return Poll::Ready(Err(invalid()));
                }
                self.incoming.resize(5 + size, 0);
                continue;
            }
            self.plaintext = self
                .receive
                .open(&self.incoming[5..], &self.incoming[..5])?;
            self.consumed = 0;
            self.incoming.truncate(5);
            self.filled = 0;
            return Poll::Ready(Ok(true));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for EncryptedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.receive_failed {
            return Poll::Ready(Err(invalid()));
        }
        if self.written < self.outgoing.len() {
            if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
                return Poll::Ready(Err(error));
            }
        }
        if self.consumed == self.plaintext.len() {
            match ready!(self.poll_record(cx)) {
                Ok(true) => {}
                Ok(false) => return Poll::Ready(Ok(())),
                Err(error) => {
                    self.receive_failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        let count = output.remaining().min(self.plaintext.len() - self.consumed);
        output.put_slice(&self.plaintext[self.consumed..self.consumed + count]);
        self.consumed += count;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> EncryptedStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.send_failed {
            return Poll::Ready(Err(invalid()));
        }
        while self.written < self.outgoing.len() {
            match ready!(Pin::new(&mut self.io).poll_write(cx, &self.outgoing[self.written..])) {
                Ok(0) => {
                    self.send_failed = true;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Ok(count) => self.written += count,
                Err(error) => {
                    self.send_failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.outgoing.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EncryptedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain(cx))?;
        let count = input.len().min(MAX_WRITE);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let size = ((count + TAG) as u16).to_be_bytes();
        let header = [HEADER[0], HEADER[1], HEADER[2], size[0], size[1]];
        let ciphertext = self.send.seal(&input[..count], &header)?;
        self.outgoing.extend_from_slice(&header);
        self.outgoing.extend(ciphertext);
        match self.poll_drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(count)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
