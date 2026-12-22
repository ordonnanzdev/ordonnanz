//! Bounded hints for TUN scheduling only. Never change routing or forwarded bytes.

const LIMIT: usize = 8192;

/// A weak DNS hint needs corroboration by the direction of traffic.
pub(crate) fn media_host(name: &str) -> bool {
    name.split('.').any(|label| {
        [
            "video",
            "audio",
            "stream",
            "media",
            "download",
            "downloads",
            "hls",
            "dash",
        ]
        .iter()
        .any(|token| label.eq_ignore_ascii_case(token))
    })
}

/// Only the bounded scheduling decision crosses the download queue.
#[derive(Clone, Copy, Default)]
pub(crate) struct ResponseWindow {
    pub(crate) end: u32,
    pub(crate) streaming: bool,
    pub(crate) explicit_type: bool,
}

/// Inspect only the first response prefix. Never search a body for a new status line.
#[derive(Default)]
pub(crate) struct ResponseHint {
    seen: usize,
    line: Vec<u8>,
    skip: bool,
    status: bool,
    partial: bool,
    range: Option<u64>,
    typed: bool,
    type_ready: bool,
    transfer_encoded: bool,
    length: Option<u64>,
    binary: bool,
    allowance: u64,
    attachment: bool,
    streaming: bool,
    done: bool,
}

impl ResponseHint {
    /// A video explicitly served as an attachment is a file transfer.
    pub(crate) fn window(&mut self, limit: u64) -> ResponseWindow {
        ResponseWindow {
            end: limit as u32, // All allowances are bounded by 2 MiB.
            explicit_type: std::mem::take(&mut self.type_ready),
            streaming: limit != 0 && self.streaming && !self.attachment,
        }
    }

    /// Return the absolute byte limit once, at the end of the headers.
    pub(crate) fn feed(&mut self, data: &[u8]) -> u64 {
        if self.done {
            return 0;
        }
        for &byte in data {
            self.seen += 1;
            if self.seen > LIMIT
                || (!self.status && self.seen <= 7 && byte != b"HTTP/1."[self.seen - 1])
            {
                return self.stop();
            }
            if byte == b'\n' {
                if !self.skip {
                    if self.line.pop() != Some(b'\r') {
                        return self.stop();
                    }
                    if !self.status {
                        let Some(code) = self.line.get(7..12) else {
                            return self.stop();
                        };
                        if !matches!(code, b"0 200" | b"1 200" | b"0 206" | b"1 206")
                            || self.line.get(12) != Some(&b' ')
                        {
                            return self.stop();
                        }
                        self.partial = code.ends_with(b"206");
                        self.status = true;
                    } else if self.line.is_empty() {
                        self.done = true;
                        self.line = Vec::new();
                        let mut limit = self.allowance;
                        if self.partial && self.range.is_some() {
                            limit = limit.max(1024 * 1024);
                        } else if self.binary && self.length.is_some_and(|n| n >= 128 * 1024) {
                            limit = limit.max(512 * 1024);
                        }
                        if self.length.is_some()
                            && (self.transfer_encoded
                                || self.range.is_some() && self.range != self.length)
                        {
                            return 0;
                        }
                        self.type_ready = self.typed;
                        return limit.min(
                            self.length
                                .or(self.range)
                                .unwrap_or(u64::MAX)
                                .saturating_add(self.seen as u64),
                        );
                    } else if !self.field() {
                        return self.stop();
                    }
                }
                self.line.clear();
                self.skip = false;
            } else if !self.skip {
                if self.line.len() >= 256 {
                    if !self.status
                        || self.line.starts_with(b"content-")
                        || self.line.starts_with(b"transfer-encoding:")
                    {
                        return self.stop();
                    }
                    self.skip = true;
                } else if self.status
                    && byte == b':'
                    && !self.line.contains(&b':')
                    && !matches!(
                        self.line.as_slice(),
                        b"content-type"
                            | b"content-range"
                            | b"content-length"
                            | b"transfer-encoding"
                            | b"content-disposition"
                    )
                {
                    // Ignore unrelated values (including cookies) even across fragmented reads.
                    self.skip = true;
                } else {
                    self.line.push(byte.to_ascii_lowercase());
                }
            }
        }
        0
    }

    fn stop(&mut self) -> u64 {
        self.done = true;
        self.line = Vec::new();
        0
    }

    fn field(&mut self) -> bool {
        let Ok(line) = std::str::from_utf8(&self.line) else {
            return false;
        };
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.trim();
        let token = value.split(';').next().unwrap_or_default().trim();
        match name {
            "content-length" => {
                let Some(length) = decimal(value) else {
                    return false;
                };
                if self.length.replace(length).is_some() {
                    return false;
                }
            }
            "transfer-encoding" => self.transfer_encoded = true,
            "content-range" => {
                if self.range.is_some() || !self.partial {
                    return false;
                }
                self.range = range_length(value);
                if self.range.is_none() {
                    return false;
                }
            }
            "content-disposition" if token == "attachment" => {
                self.attachment = true;
                self.allowance = self.allowance.max(512 * 1024)
            }
            "content-type" => {
                if self.typed
                    || !token.split_once('/').is_some_and(|(kind, subtype)| {
                        !kind.is_empty()
                            && !subtype.is_empty()
                            && !subtype.contains('/')
                            && !token.bytes().any(|b| b.is_ascii_whitespace())
                    })
                {
                    return false;
                }
                self.typed = true;
                self.binary = token == "application/octet-stream";
                let bytes = if token.starts_with("video/")
                    || token.starts_with("audio/")
                    || matches!(
                        token,
                        "application/vnd.apple.mpegurl"
                            | "application/x-mpegurl"
                            | "application/dash+xml"
                    ) {
                    self.streaming = true;
                    2 * 1024 * 1024
                } else if token.starts_with("image/") {
                    256 * 1024
                } else {
                    0
                };
                self.allowance = self.allowance.max(bytes);
            }
            _ => {}
        }
        true
    }
}

fn decimal(value: &str) -> Option<u64> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn range_length(value: &str) -> Option<u64> {
    let (interval, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = interval.split_once('-')?;
    let end = decimal(end)?;
    if total != "*" && end >= decimal(total)? {
        return None;
    }
    end.checked_sub(decimal(start)?)?.checked_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::DownloadPace;
    use std::time::Instant;

    #[test]
    fn fragmented_headers_set_bounded_priority_once() {
        for (fields, kib) in [
            ("Content-Type: Video/mp4; codecs=test", 2048),
            ("Content-Type: audio/webm", 2048),
            ("Content-Type: application/vnd.apple.mpegurl", 2048),
            ("Content-Type: application/dash+xml", 2048),
            ("content-type: image/webp", 256),
            ("Content-Disposition: attachment; filename=test", 512),
            (
                "Content-Type: application/octet-stream\r\nContent-Length: 1000000",
                512,
            ),
            ("Content-Type: application/octet-stream", 0),
            ("Content-Type: text/html", 0),
        ] {
            let header = format!("HTTP/1.1 200 OK\r\nSet-Cookie: ignored\r\n{fields}\r\n\r\n");
            for width in 1..=header.len() {
                let mut hint = ResponseHint::default();
                assert_eq!(
                    header
                        .as_bytes()
                        .chunks(width)
                        .map(|part| hint.feed(part))
                        .sum::<u64>(),
                    kib * 1024
                );
                assert_eq!(
                    hint.feed(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n"),
                    0
                );
                assert!(hint.done && hint.line.capacity() == 0);
            }
        }
        let short = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-19/*\r\n\r\n";
        assert_eq!(ResponseHint::default().feed(short), short.len() as u64 + 10);
        let partial = b"HTTP/1.0 206 Partial Content\r\nContent-Range: bytes 0-99999/200000\r\nContent-Length: 100000\r\n\r\n";
        assert_eq!(
            ResponseHint::default().feed(partial),
            partial.len() as u64 + 100000
        );
    }

    #[test]
    fn opaque_invalid_and_oversized_prefixes_never_restart() {
        for prefix in [
            b"\x16\x03\x03".as_slice(),
            b"HTTP/1.1 404 Error\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
        ] {
            let mut hint = ResponseHint::default();
            assert_eq!(hint.feed(prefix), 0);
            assert_eq!(hint.feed(b"Content-Type: video/mp4\r\n\r\n"), 0);
        }
        let mut hint = ResponseHint::default();
        hint.feed(b"HTTP/1.1 200 OK\r\nSet-Cookie: ");
        hint.feed(&[b'x'; LIMIT]);
        assert!(hint.done && hint.line.capacity() == 0);
        assert_eq!(hint.feed(b"\r\nContent-Type: video/mp4\r\n\r\n"), 0);
    }

    #[test]
    fn scheduling_hint_rejects_malformed_or_ambiguous_fields() {
        for fields in [
            "Content-Range: bytes invalid/",
            "Content-Range: bytes 30-10/50",
            "Content-Range: bytes 0-50/50",
            "Content-Range: bytes 0-49/50\r\nContent-Length: 100",
            "Content-Type: video/",
            "Content-Type: video/mp4\r\nContent-Type: text/plain",
            "Content-Type: video/mp4\r\nContent-Length: +1234",
            "Content-Type: video/mp4\r\nTransfer-Encoding: chunked\r\nContent-Length: 100000",
        ] {
            let header = format!("HTTP/1.1 206 Partial Content\r\n{fields}\r\n\r\n");
            assert_eq!(
                ResponseHint::default().feed(header.as_bytes()),
                0,
                "{fields}"
            );
        }
    }

    #[test]
    fn domain_requires_download_dominance_and_expires() {
        let now = Instant::now();
        for (domain, upload, priority) in [
            ("Media.example", 1000, true),
            ("notmedia.example", 1000, false),
            ("video.example", 32000, false),
        ] {
            let mut pace = DownloadPace::default().with_domain(Some(domain.into()));
            pace.request(now, upload);
            pace.record(now, 128 * 1024);
            assert_eq!(pace.prefers_low_latency(), priority);
            pace.record(now, 256 * 1024);
            assert!(!pace.prefers_low_latency());
        }
    }
}
