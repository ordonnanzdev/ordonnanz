//! VLESS Vision flow (`P-09`): block framing, padding builder and direct-copy state machine.
//!
//! After the VLESS request header with `flow = xtls-rprx-vision`, the stream carries
//! blocks `command(1) | contentLen(2 BE) | paddingLen(2 BE) | content | padding`. The first
//! block is prefixed with the 16-byte VLESS user UUID. Commands are `Continue` (0x00),
//! `End` (0x01) and `Direct` (0x02). Padding follows the reference Xray seed formula and is
//! clamped so a block never exceeds the 8192-byte buffer minus 21 bytes of UUID/header
//! overhead. When the writer sees a complete TLS application-data record it emits `End`
//! (or `Direct` when XTLS splice is enabled) and both directions switch to raw copy; the
//! decoder treats all bytes after `End`/`Direct` as untransformed payload.

/// Length of the VLESS user UUID prefix on the first Vision block.
pub const USER_ID_LEN: usize = 16;
/// Block header length: command byte plus two `u16` lengths.
pub const BLOCK_HEADER_LEN: usize = 5;
/// Reference Vision buffer size (`buf.Size` in Xray-core).
pub const BUFFER_SIZE: usize = 8192;
/// Bytes reserved for the UUID prefix and block header (`BUFFER_SIZE - 21`).
pub const MAX_BLOCK_CONTENT: usize = BUFFER_SIZE - 21;
/// Default Vision padding seed: long threshold, long bound, long floor, short bound.
pub const DEFAULT_PADDING_SEED: [u32; 4] = [900, 500, 900, 256];
/// TLS application-data record prefix (`application_data`, TLS 1.2/1.3 major/minor).
pub const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];

/// Vision block command byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VisionCommand {
    /// More padded blocks follow.
    Continue = 0,
    /// End padding and continue with raw payload bytes.
    End = 1,
    /// End padding and switch to direct raw splice copy.
    Direct = 2,
}

impl VisionCommand {
    /// Parse a command byte.
    ///
    /// # Errors
    ///
    /// Returns [`VisionError::UnknownCommand`] for bytes above 2.
    pub fn from_u8(byte: u8) -> Result<Self, VisionError> {
        match byte {
            0 => Ok(Self::Continue),
            1 => Ok(Self::End),
            2 => Ok(Self::Direct),
            other => Err(VisionError::UnknownCommand(other)),
        }
    }

    /// The wire byte.
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Why a Vision block or operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VisionError {
    /// Input ended before a block header, content or padding completed.
    #[error("truncated Vision block")]
    Truncated,
    /// Command byte is not 0, 1 or 2.
    #[error("unknown Vision command {0}")]
    UnknownCommand(u8),
    /// The first block did not start with the expected user UUID.
    #[error("Vision user UUID prefix does not match")]
    UserIdMismatch,
    /// Content exceeds the block content limit or the requested buffer.
    #[error("Vision block content of {0} bytes is too large")]
    BlockTooLarge(usize),
    /// Explicit padding exceeds the room left in the block.
    #[error("Vision padding of {padding} bytes exceeds the limit of {max}")]
    PaddingTooLarge {
        /// Requested padding bytes.
        padding: usize,
        /// Maximum padding bytes for this content and buffer.
        max: usize,
    },
    /// Padding length does not fit the 16-bit wire field.
    #[error("Vision padding of {0} bytes exceeds 65535")]
    PaddingTooLong(usize),
    /// Buffer size is smaller than the 21-byte reserved overhead.
    #[error("Vision buffer size {0} is smaller than 21 bytes")]
    BufferTooSmall(usize),
    /// Framing a block after direct copy is active is invalid.
    #[error("Vision direct copy is active; only raw writes are allowed")]
    DirectCopyActive,
}

/// Compute the padding length for one block using the reference seed formula.
///
/// For content shorter than `seed[0]` under `long_padding`, padding targets
/// `seed[2] + rand(seed[1]) - content_len`; otherwise it is `rand(seed[3])`. The result is
/// clamped to the room left after 21 bytes of UUID/header overhead.
///
/// # Errors
///
/// Returns [`VisionError::BufferTooSmall`] for buffers under 21 bytes,
/// [`VisionError::BlockTooLarge`] when content exceeds the buffer room, or
/// [`VisionError::PaddingTooLong`] when the clamped padding exceeds `u16::MAX`.
pub fn compute_padding_len(
    content_len: usize,
    long_padding: bool,
    seed: [u32; 4],
    buffer_size: usize,
    mut entropy: impl FnMut() -> u32,
) -> Result<u16, VisionError> {
    if buffer_size < 21 {
        return Err(VisionError::BufferTooSmall(buffer_size));
    }
    let max_content = buffer_size - 21;
    if content_len > max_content {
        return Err(VisionError::BlockTooLarge(content_len));
    }
    let content_i64 =
        i64::try_from(content_len).map_err(|_| VisionError::BlockTooLarge(content_len))?;
    let threshold = usize::try_from(seed[0]).unwrap_or(usize::MAX);
    let padding = if content_len < threshold && long_padding {
        let bound = i64::from(seed[1]);
        let draw = if bound > 0 {
            i64::from(entropy()) % bound
        } else {
            0
        };
        draw + i64::from(seed[2]) - content_i64
    } else {
        let bound = i64::from(seed[3]);
        if bound > 0 {
            i64::from(entropy()) % bound
        } else {
            0
        }
    };
    let max_padding = i64::try_from(max_content - content_len)
        .map_err(|_| VisionError::PaddingTooLong(usize::MAX))?;
    let padding = padding.clamp(0, max_padding);
    let padding = usize::try_from(padding).map_err(|_| VisionError::PaddingTooLong(usize::MAX))?;
    u16::try_from(padding).map_err(|_| VisionError::PaddingTooLong(padding))
}

/// Build one Vision block with generated padding.
///
/// The first block passes `Some(&user_id)` so the 16-byte UUID prefix is prepended.
/// `buffer_size` is normally [`BUFFER_SIZE`]; the lower-level parameter is exposed for
/// compact clamp tests.
///
/// # Errors
///
/// Returns [`VisionError`] for invalid buffer/content sizes or a padding length that cannot
/// fit the u16 header field.
pub fn build_block(
    command: VisionCommand,
    content: &[u8],
    prefix_user_id: Option<&[u8; USER_ID_LEN]>,
    long_padding: bool,
    seed: [u32; 4],
    buffer_size: usize,
    mut entropy: impl FnMut() -> u32,
) -> Result<Vec<u8>, VisionError> {
    if content.len() > usize::from(u16::MAX) {
        return Err(VisionError::BlockTooLarge(content.len()));
    }
    let padding_len =
        compute_padding_len(content.len(), long_padding, seed, buffer_size, &mut entropy)?;
    let mut output = Vec::with_capacity(
        prefix_user_id.map_or(0, |_| USER_ID_LEN)
            + BLOCK_HEADER_LEN
            + content.len()
            + usize::from(padding_len),
    );
    if let Some(user_id) = prefix_user_id {
        output.extend_from_slice(user_id);
    }
    output.push(command.to_u8());
    output.extend_from_slice(&(content.len() as u16).to_be_bytes());
    output.extend_from_slice(&padding_len.to_be_bytes());
    output.extend_from_slice(content);
    let target = output.len() + usize::from(padding_len);
    output.resize(target, 0);
    Ok(output)
}

/// One explicit Vision block with a caller-chosen padding length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisionBlock {
    /// Block command.
    pub command: VisionCommand,
    /// Payload bytes (padding excluded).
    pub content: Vec<u8>,
    /// Padding bytes appended after the content.
    pub padding_len: u16,
}

impl VisionBlock {
    /// Encode this block, optionally prefixed with the 16-byte user UUID.
    ///
    /// # Errors
    ///
    /// Returns [`VisionError::BlockTooLarge`] when content exceeds [`MAX_BLOCK_CONTENT`]
    /// or [`VisionError::PaddingTooLarge`] when padding would overflow the reserved buffer.
    pub fn encode(
        &self,
        prefix_user_id: Option<&[u8; USER_ID_LEN]>,
    ) -> Result<Vec<u8>, VisionError> {
        if self.content.len() > MAX_BLOCK_CONTENT {
            return Err(VisionError::BlockTooLarge(self.content.len()));
        }
        let max_padding = MAX_BLOCK_CONTENT - self.content.len();
        if usize::from(self.padding_len) > max_padding {
            return Err(VisionError::PaddingTooLarge {
                padding: usize::from(self.padding_len),
                max: max_padding,
            });
        }
        let mut output = Vec::with_capacity(
            prefix_user_id.map_or(0, |_| USER_ID_LEN)
                + BLOCK_HEADER_LEN
                + self.content.len()
                + usize::from(self.padding_len),
        );
        if let Some(user_id) = prefix_user_id {
            output.extend_from_slice(user_id);
        }
        output.push(self.command.to_u8());
        output.extend_from_slice(&(self.content.len() as u16).to_be_bytes());
        output.extend_from_slice(&self.padding_len.to_be_bytes());
        output.extend_from_slice(&self.content);
        let target = output.len() + usize::from(self.padding_len);
        output.resize(target, 0);
        Ok(output)
    }

    /// Decode one complete block, optionally verifying and skipping a UUID prefix.
    ///
    /// # Errors
    ///
    /// Returns [`VisionError::Truncated`] for a short prefix/header/body,
    /// [`VisionError::UserIdMismatch`] when the prefix differs, or
    /// [`VisionError::UnknownCommand`] for command bytes outside 0..=2.
    pub fn decode(
        bytes: &[u8],
        prefix_user_id: Option<&[u8; USER_ID_LEN]>,
    ) -> Result<(Self, usize), VisionError> {
        let mut cursor = 0_usize;
        if let Some(expected) = prefix_user_id {
            let prefix = bytes.get(..USER_ID_LEN).ok_or(VisionError::Truncated)?;
            if prefix != expected.as_slice() {
                return Err(VisionError::UserIdMismatch);
            }
            cursor = USER_ID_LEN;
        }
        let header_end = cursor
            .checked_add(BLOCK_HEADER_LEN)
            .ok_or(VisionError::Truncated)?;
        let header = bytes
            .get(cursor..header_end)
            .ok_or(VisionError::Truncated)?;
        let command = VisionCommand::from_u8(header[0])?;
        let content_len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let padding_len = u16::from_be_bytes([header[3], header[4]]);
        let content_end = header_end
            .checked_add(content_len)
            .ok_or(VisionError::Truncated)?;
        let end = content_end
            .checked_add(usize::from(padding_len))
            .ok_or(VisionError::Truncated)?;
        if bytes.len() < end {
            return Err(VisionError::Truncated);
        }
        Ok((
            Self {
                command,
                content: bytes[header_end..content_end].to_vec(),
                padding_len,
            },
            end,
        ))
    }
}

/// Padding writer state for one direction of a Vision stream.
#[derive(Debug, Clone)]
pub struct VisionWriter {
    user_id: [u8; USER_ID_LEN],
    seed: [u32; 4],
    buffer_size: usize,
    first_block: bool,
    padding: bool,
    direct_copy: bool,
}

impl VisionWriter {
    /// Create a writer for a VLESS user UUID with the default seed and buffer size.
    pub fn new(user_id: [u8; USER_ID_LEN]) -> Self {
        Self {
            user_id,
            seed: DEFAULT_PADDING_SEED,
            buffer_size: BUFFER_SIZE,
            first_block: true,
            padding: true,
            direct_copy: false,
        }
    }

    /// Override the padding seed (`[threshold, long_bound, long_floor, short_bound]`).
    pub fn with_seed(mut self, seed: [u32; 4]) -> Self {
        self.seed = seed;
        self
    }

    /// Override the buffer size used for padding clamps (normally [`BUFFER_SIZE`]).
    pub fn with_buffer_size(mut self, buffer_size: usize) -> Self {
        self.buffer_size = buffer_size;
        self
    }

    /// The VLESS user UUID written as the first block prefix.
    pub fn user_id(&self) -> &[u8; USER_ID_LEN] {
        &self.user_id
    }

    /// Whether the next block will carry the UUID prefix.
    pub fn first_block_pending(&self) -> bool {
        self.first_block
    }

    /// Whether padding framing is still active.
    pub fn is_padding(&self) -> bool {
        self.padding
    }

    /// Whether direct raw splice copy is active.
    pub fn is_direct_copy(&self) -> bool {
        self.direct_copy
    }

    /// Encode one explicit block, prefixing the UUID on the first block.
    ///
    /// `End` disables padding framing; `Direct` also enables direct-copy mode. Once direct
    /// copy is active, further block framing returns [`VisionError::DirectCopyActive`].
    ///
    /// # Errors
    ///
    /// Returns [`VisionError`] from [`build_block`] or when direct copy is already active.
    pub fn write_block(
        &mut self,
        command: VisionCommand,
        content: &[u8],
        long_padding: bool,
        entropy: impl FnMut() -> u32,
    ) -> Result<Vec<u8>, VisionError> {
        if self.direct_copy {
            return Err(VisionError::DirectCopyActive);
        }
        let prefix = if self.first_block {
            Some(&self.user_id)
        } else {
            None
        };
        let block = build_block(
            command,
            content,
            prefix,
            long_padding,
            self.seed,
            self.buffer_size,
            entropy,
        )?;
        self.first_block = false;
        match command {
            VisionCommand::Continue => {}
            VisionCommand::End => self.padding = false,
            VisionCommand::Direct => {
                self.padding = false;
                self.direct_copy = true;
            }
        }
        Ok(block)
    }

    /// Write one payload chunk through the Vision flow state machine.
    ///
    /// While padding is active, a chunk that is a complete TLS application-data record
    /// (starts with `17 03 03` and contains whole records) ends padding: it emits `Direct`
    /// when `enable_direct` is set, otherwise `End`. All later writes return the payload
    /// unchanged (raw splice path). Incomplete or non-application chunks emit `Continue`.
    ///
    /// # Errors
    ///
    /// Returns [`VisionError`] when a framed block cannot be built.
    pub fn write_chunk(
        &mut self,
        content: &[u8],
        long_padding: bool,
        enable_direct: bool,
        entropy: impl FnMut() -> u32,
    ) -> Result<Vec<u8>, VisionError> {
        if self.direct_copy || !self.padding {
            return Ok(content.to_vec());
        }
        let complete_application_record = content.starts_with(&TLS_APPLICATION_DATA_START)
            && is_complete_tls_application_record(content);
        if complete_application_record {
            let command = if enable_direct {
                VisionCommand::Direct
            } else {
                VisionCommand::End
            };
            // The reference passes longPadding=true for the record that ends padding.
            self.write_block(command, content, true, entropy)
        } else {
            self.write_block(VisionCommand::Continue, content, long_padding, entropy)
        }
    }
}

/// Detect whether `bytes` consists only of one or more complete TLS application-data records.
///
/// Each record starts with `17 03 03`, announces a big-endian `u16` payload length and has
/// that many bytes present. Partial, differently typed or zero-length records return false.
pub fn is_complete_tls_application_record(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut index = 0_usize;
    while index < bytes.len() {
        let Some(header) = bytes.get(index..index + 5) else {
            return false;
        };
        if header[..3] != TLS_APPLICATION_DATA_START {
            return false;
        }
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if record_len == 0 {
            return false;
        }
        index += 5;
        let Some(end) = index.checked_add(record_len) else {
            return false;
        };
        if bytes.len() < end {
            return false;
        }
        index = end;
    }
    true
}

/// Result of one [`VisionDecoder::feed`] call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisionDecoded {
    /// Payload/content bytes extracted (or passed through in raw mode).
    pub content: Vec<u8>,
    /// Number of padding bytes silently discarded in this feed.
    pub padding_bytes: usize,
    /// Number of blocks completed in this feed.
    pub completed_blocks: usize,
    /// Whether direct-copy mode is active after this feed.
    pub direct_copy: bool,
    /// Whether an `End` block was completed.
    pub ended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    InitialUser {
        collected: usize,
    },
    Header {
        buf: [u8; BLOCK_HEADER_LEN],
        collected: usize,
    },
    Content {
        command: VisionCommand,
        content_remaining: usize,
        padding_after: usize,
    },
    Padding {
        command: VisionCommand,
        padding_remaining: usize,
    },
    Raw,
}

/// Streaming Vision block decoder with UUID verification and raw passthrough after End/Direct.
#[derive(Debug, Clone)]
pub struct VisionDecoder {
    user_id: [u8; USER_ID_LEN],
    state: DecoderState,
    direct_copy: bool,
    ended: bool,
}

impl VisionDecoder {
    /// Create a decoder that expects `user_id` as the first block's 16-byte prefix.
    pub fn new(user_id: [u8; USER_ID_LEN]) -> Self {
        Self {
            user_id,
            state: DecoderState::InitialUser { collected: 0 },
            direct_copy: false,
            ended: false,
        }
    }

    /// Whether the `Direct` command switched the stream to raw copy.
    pub fn is_direct_copy(&self) -> bool {
        self.direct_copy
    }

    /// Whether the `End` command finished padding.
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Whether the decoder is passing bytes through without block parsing.
    pub fn is_raw_mode(&self) -> bool {
        matches!(self.state, DecoderState::Raw)
    }

    /// Whether the UUID prefix has been consumed.
    pub fn has_started(&self) -> bool {
        !matches!(self.state, DecoderState::InitialUser { .. })
    }

    fn finish_block(&mut self, command: VisionCommand, decoded: &mut VisionDecoded) {
        decoded.completed_blocks += 1;
        match command {
            VisionCommand::Continue => {
                self.state = DecoderState::Header {
                    buf: [0; BLOCK_HEADER_LEN],
                    collected: 0,
                };
            }
            VisionCommand::End => {
                self.state = DecoderState::Raw;
                self.ended = true;
            }
            VisionCommand::Direct => {
                self.state = DecoderState::Raw;
                self.direct_copy = true;
            }
        }
    }

    /// Feed a chunk of bytes (possibly split at any boundary) and extract payload.
    ///
    /// # Errors
    ///
    /// Returns [`VisionError::UserIdMismatch`] when the first 16 bytes differ from the
    /// configured UUID and [`VisionError::UnknownCommand`] for a command outside 0..=2.
    pub fn feed(&mut self, input: &[u8]) -> Result<VisionDecoded, VisionError> {
        let mut decoded = VisionDecoded::default();
        let mut index = 0_usize;
        while index < input.len() {
            match self.state {
                DecoderState::Raw => {
                    decoded.content.extend_from_slice(&input[index..]);
                    index = input.len();
                }
                DecoderState::InitialUser { collected } => {
                    if input[index] != self.user_id[collected] {
                        return Err(VisionError::UserIdMismatch);
                    }
                    index += 1;
                    if collected + 1 == USER_ID_LEN {
                        self.state = DecoderState::Header {
                            buf: [0; BLOCK_HEADER_LEN],
                            collected: 0,
                        };
                    } else {
                        self.state = DecoderState::InitialUser {
                            collected: collected + 1,
                        };
                    }
                }
                DecoderState::Header { mut buf, collected } => {
                    buf[collected] = input[index];
                    index += 1;
                    if collected + 1 < BLOCK_HEADER_LEN {
                        self.state = DecoderState::Header {
                            buf,
                            collected: collected + 1,
                        };
                    } else {
                        let command = VisionCommand::from_u8(buf[0])?;
                        let content_len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                        let padding_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                        if content_len > 0 {
                            self.state = DecoderState::Content {
                                command,
                                content_remaining: content_len,
                                padding_after: padding_len,
                            };
                        } else if padding_len > 0 {
                            self.state = DecoderState::Padding {
                                command,
                                padding_remaining: padding_len,
                            };
                        } else {
                            self.finish_block(command, &mut decoded);
                        }
                    }
                }
                DecoderState::Content {
                    command,
                    content_remaining,
                    padding_after,
                } => {
                    let take = (input.len() - index).min(content_remaining);
                    decoded
                        .content
                        .extend_from_slice(&input[index..index + take]);
                    index += take;
                    let remaining = content_remaining - take;
                    if remaining > 0 {
                        self.state = DecoderState::Content {
                            command,
                            content_remaining: remaining,
                            padding_after,
                        };
                    } else if padding_after > 0 {
                        self.state = DecoderState::Padding {
                            command,
                            padding_remaining: padding_after,
                        };
                    } else {
                        self.finish_block(command, &mut decoded);
                    }
                }
                DecoderState::Padding {
                    command,
                    padding_remaining,
                } => {
                    let take = (input.len() - index).min(padding_remaining);
                    decoded.padding_bytes += take;
                    index += take;
                    let remaining = padding_remaining - take;
                    if remaining > 0 {
                        self.state = DecoderState::Padding {
                            command,
                            padding_remaining: remaining,
                        };
                    } else {
                        self.finish_block(command, &mut decoded);
                    }
                }
            }
        }
        decoded.direct_copy = self.direct_copy;
        decoded.ended = self.ended;
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/vless/vision.json");

    fn hex_decode(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("utf8");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn seed_from(value: &serde_json::Value) -> [u32; 4] {
        let array = value.as_array().expect("seed array");
        [
            u32::try_from(array[0].as_u64().expect("seed")).expect("u32"),
            u32::try_from(array[1].as_u64().expect("seed")).expect("u32"),
            u32::try_from(array[2].as_u64().expect("seed")).expect("u32"),
            u32::try_from(array[3].as_u64().expect("seed")).expect("u32"),
        ]
    }

    fn user_id_from(value: &serde_json::Value) -> [u8; USER_ID_LEN] {
        hex_decode(value.as_str().expect("user id"))
            .try_into()
            .expect("16-byte user id")
    }

    #[test]
    fn blocks_match_pinned_fixture_bytes() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let user_id = user_id_from(&fixture["user_id"]);
        assert_eq!(seed_from(&fixture["default_seed"]), DEFAULT_PADDING_SEED);
        let cases = fixture["cases"].as_object().expect("cases");
        for (name, case) in cases {
            let command = VisionCommand::from_u8(
                u8::try_from(case["command"].as_u64().expect("command")).expect("u8"),
            )
            .expect("command");
            let content = hex_decode(case["content_hex"].as_str().expect("content"));
            let entropy = u32::try_from(case["entropy"].as_u64().expect("entropy")).expect("u32");
            let seed = seed_from(&case["seed"]);
            let buffer_size =
                usize::try_from(case["buffer_size"].as_u64().expect("buffer")).expect("usize");
            let prefixed = case["prefix_user_id"].as_bool().expect("prefix flag");
            let expected_hex = case["block_hex"].as_str().expect("block hex");
            let bytes = build_block(
                command,
                &content,
                if prefixed { Some(&user_id) } else { None },
                case["long_padding"].as_bool().expect("long padding"),
                seed,
                buffer_size,
                || entropy,
            )
            .unwrap_or_else(|error| panic!("case {name}: {error}"));
            assert_eq!(hex(&bytes), expected_hex, "case {name}");
            let prefix = if prefixed { Some(&user_id) } else { None };
            let (decoded, consumed) = VisionBlock::decode(&bytes, prefix)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(consumed, bytes.len(), "case {name}");
            assert_eq!(decoded.command, command, "case {name}");
            assert_eq!(decoded.content, content, "case {name}");
            assert_eq!(
                usize::from(decoded.padding_len),
                usize::try_from(case["padding_len"].as_u64().expect("padding")).expect("usize"),
                "case {name}"
            );
            assert_eq!(
                hex(&decoded.encode(prefix).expect("re-encode")),
                expected_hex,
                "case {name}"
            );
            assert_eq!(
                VisionBlock::decode(&bytes[..bytes.len() - 1], prefix),
                Err(VisionError::Truncated),
                "case {name} truncation"
            );
        }
        let first = hex_decode(
            cases["first_short"]["block_hex"]
                .as_str()
                .expect("first hex"),
        );
        let wrong_id = [0xAA_u8; USER_ID_LEN];
        assert_eq!(
            VisionBlock::decode(&first, Some(&wrong_id)),
            Err(VisionError::UserIdMismatch)
        );
        let mut bad_command = first.clone();
        bad_command[USER_ID_LEN] = 9;
        assert_eq!(
            VisionBlock::decode(&bad_command, Some(&user_id)),
            Err(VisionError::UnknownCommand(9))
        );
        assert_eq!(
            VisionBlock::decode(&first[..10], Some(&user_id)),
            Err(VisionError::Truncated)
        );
    }

    #[test]
    fn padding_formula_and_clamps_match_reference_rules() {
        assert_eq!(
            compute_padding_len(20, true, DEFAULT_PADDING_SEED, BUFFER_SIZE, || 100).expect("pad"),
            980
        );
        assert_eq!(
            compute_padding_len(20, false, DEFAULT_PADDING_SEED, BUFFER_SIZE, || 300).expect("pad"),
            44
        );
        assert_eq!(
            compute_padding_len(1000, true, DEFAULT_PADDING_SEED, BUFFER_SIZE, || 300)
                .expect("pad"),
            44
        );
        assert_eq!(
            compute_padding_len(40, true, DEFAULT_PADDING_SEED, 64, || 200).expect("pad"),
            3
        );
        assert_eq!(
            compute_padding_len(43, false, DEFAULT_PADDING_SEED, 64, || 200).expect("pad"),
            0
        );
        assert_eq!(
            compute_padding_len(44, false, DEFAULT_PADDING_SEED, 64, || 200),
            Err(VisionError::BlockTooLarge(44))
        );
        assert_eq!(
            compute_padding_len(0, false, DEFAULT_PADDING_SEED, 20, || 0),
            Err(VisionError::BufferTooSmall(20))
        );
        assert_eq!(
            compute_padding_len(
                MAX_BLOCK_CONTENT + 1,
                false,
                DEFAULT_PADDING_SEED,
                BUFFER_SIZE,
                || 0
            ),
            Err(VisionError::BlockTooLarge(MAX_BLOCK_CONTENT + 1))
        );
        assert_eq!(
            compute_padding_len(100, true, [1000, 70_000, 70_000, 1], 100_000, || 0),
            Err(VisionError::PaddingTooLong(69_900))
        );
        let max_content = vec![0x5A; MAX_BLOCK_CONTENT];
        let full = build_block(
            VisionCommand::Continue,
            &max_content,
            None,
            false,
            DEFAULT_PADDING_SEED,
            BUFFER_SIZE,
            || 200,
        )
        .expect("full block");
        assert_eq!(full.len(), BLOCK_HEADER_LEN + MAX_BLOCK_CONTENT);
        assert_eq!(&full[3..5], &[0, 0]);
        let oversized = vec![0x5A; MAX_BLOCK_CONTENT + 1];
        assert!(
            build_block(
                VisionCommand::Continue,
                &oversized,
                None,
                false,
                DEFAULT_PADDING_SEED,
                BUFFER_SIZE,
                || 0,
            )
            .is_err()
        );

        let mut block = VisionBlock {
            command: VisionCommand::Continue,
            content: max_content,
            padding_len: 1,
        };
        assert_eq!(
            block.encode(None),
            Err(VisionError::PaddingTooLarge { padding: 1, max: 0 })
        );
        block.content = oversized;
        block.padding_len = 0;
        assert_eq!(
            block.encode(None),
            Err(VisionError::BlockTooLarge(MAX_BLOCK_CONTENT + 1))
        );
    }

    #[test]
    fn tls_application_record_detection_handles_partial_and_multiple_records() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let record = hex_decode(
            fixture["tls_application_record_hex"]
                .as_str()
                .expect("record"),
        );
        assert!(is_complete_tls_application_record(&record));
        assert!(!is_complete_tls_application_record(
            &record[..record.len() - 1]
        ));
        assert!(!is_complete_tls_application_record(&[]));
        let mut two = record.clone();
        two.extend_from_slice(&record);
        assert!(is_complete_tls_application_record(&two));
        let mut trailing = record.clone();
        trailing.push(0);
        assert!(!is_complete_tls_application_record(&trailing));
        let mut wrong_type = record.clone();
        wrong_type[0] = 0x16;
        assert!(!is_complete_tls_application_record(&wrong_type));
        assert!(!is_complete_tls_application_record(&[
            0x17, 0x03, 0x03, 0, 0
        ]));
        assert!(!is_complete_tls_application_record(&[
            0x17, 0x03, 0x03, 0, 1
        ]));
    }

    #[test]
    fn writer_prefixes_first_block_and_switches_to_raw_copy() {
        let user_id = [0x11_u8; USER_ID_LEN];
        let record = vec![0x17, 0x03, 0x03, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];
        let mut writer = VisionWriter::new(user_id).with_seed([32, 8, 24, 16]);
        assert!(writer.first_block_pending());
        assert!(writer.is_padding());
        assert!(!writer.is_direct_copy());
        assert_eq!(writer.user_id(), &user_id);

        let first = writer
            .write_chunk(b"handshake", true, true, || 5)
            .expect("first chunk");
        let (block, consumed) = VisionBlock::decode(&first, Some(&user_id)).expect("first block");
        assert_eq!(consumed, first.len());
        assert_eq!(block.command, VisionCommand::Continue);
        assert_eq!(block.content, b"handshake");
        // content len 9 < 32, long branch: (5 % 8) + 24 - 9 = 20.
        assert_eq!(block.padding_len, 20);
        assert!(!writer.first_block_pending());
        assert!(writer.is_padding());
        assert!(!writer.is_direct_copy());

        let incomplete = writer
            .write_chunk(&record[..record.len() - 1], true, true, || 9)
            .expect("incomplete");
        let (block, _) = VisionBlock::decode(&incomplete, None).expect("continue block");
        assert_eq!(block.command, VisionCommand::Continue);
        assert!(writer.is_padding());

        let direct = writer
            .write_chunk(&record, true, true, || 7)
            .expect("direct");
        let (block, _) = VisionBlock::decode(&direct, None).expect("direct block");
        assert_eq!(block.command, VisionCommand::Direct);
        assert_eq!(block.content, record);
        // Complete record uses long branch: (7 % 8) + 24 - 10 = 21.
        assert_eq!(block.padding_len, 21);
        assert!(!writer.is_padding());
        assert!(writer.is_direct_copy());
        assert_eq!(
            writer
                .write_chunk(b"raw splice", false, true, || 0)
                .expect("raw"),
            b"raw splice"
        );
        assert_eq!(
            writer.write_block(VisionCommand::Continue, b"x", false, || 0),
            Err(VisionError::DirectCopyActive)
        );
    }

    #[test]
    fn writer_ends_padding_without_splice_and_reports_errors() {
        let user_id = [0x22_u8; USER_ID_LEN];
        let record = vec![0x17, 0x03, 0x03, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];
        let mut writer = VisionWriter::new(user_id).with_seed([32, 8, 24, 16]);
        let end = writer
            .write_chunk(&record, true, false, || 6)
            .expect("end block");
        let (block, _) = VisionBlock::decode(&end, Some(&user_id)).expect("decode end");
        assert_eq!(block.command, VisionCommand::End);
        assert!(!writer.is_padding());
        assert!(!writer.is_direct_copy());
        assert_eq!(
            writer.write_chunk(b"tail", true, false, || 0).expect("raw"),
            b"tail"
        );
    }

    #[test]
    fn decoder_streams_split_blocks_and_passes_through_after_end() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let user_id = user_id_from(&fixture["user_id"]);
        let first = hex_decode(
            fixture["cases"]["first_short"]["block_hex"]
                .as_str()
                .expect("first"),
        );
        let end = hex_decode(fixture["cases"]["end"]["block_hex"].as_str().expect("end"));
        let trailing = hex_decode(
            fixture["stream_after_end"]["trailing_hex"]
                .as_str()
                .expect("trailing"),
        );
        let mut stream = Vec::new();
        stream.extend_from_slice(&first);
        stream.extend_from_slice(&end);
        stream.extend_from_slice(&trailing);

        let mut decoder = VisionDecoder::new(user_id);
        let mut content = Vec::new();
        let mut padding_bytes = 0;
        let mut completed_blocks = 0;
        for chunk in stream.chunks(3) {
            let decoded = decoder.feed(chunk).expect("feed");
            content.extend_from_slice(&decoded.content);
            padding_bytes += decoded.padding_bytes;
            completed_blocks += decoded.completed_blocks;
        }
        let end_content = hex_decode(
            fixture["cases"]["end"]["content_hex"]
                .as_str()
                .expect("end content"),
        );
        let mut expected = b"hello".to_vec();
        expected.extend_from_slice(&end_content);
        expected.extend_from_slice(&trailing);
        assert_eq!(content, expected);
        assert_eq!(padding_bytes, 42 + 20);
        assert_eq!(completed_blocks, 2);
        assert!(decoder.is_ended());
        assert!(!decoder.is_direct_copy());
        assert!(decoder.is_raw_mode());
        assert!(decoder.has_started());
        let passthrough = decoder.feed(&[0, 0, 1, 0, 0, 0x42]).expect("raw");
        assert_eq!(passthrough.content, vec![0, 0, 1, 0, 0, 0x42]);
        assert_eq!(passthrough.padding_bytes, 0);
    }

    #[test]
    fn decoder_direct_copy_starts_after_padding_and_rejects_bad_prefix_or_command() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let user_id = user_id_from(&fixture["user_id"]);
        let first = hex_decode(
            fixture["cases"]["first_short"]["block_hex"]
                .as_str()
                .expect("first"),
        );
        let direct = hex_decode(
            fixture["cases"]["direct"]["block_hex"]
                .as_str()
                .expect("direct"),
        );
        let trailing = hex_decode(
            fixture["stream_after_direct"]["trailing_hex"]
                .as_str()
                .expect("trailing"),
        );
        let mut stream = Vec::new();
        stream.extend_from_slice(&first);
        stream.extend_from_slice(&direct);
        stream.extend_from_slice(&trailing);

        let direct_end = first.len() + direct.len();
        let mut decoder = VisionDecoder::new(user_id);
        let mut content = Vec::new();
        let mut padding_bytes = 0;
        for byte in &stream[..direct_end - 1] {
            let decoded = decoder.feed(std::slice::from_ref(byte)).expect("feed");
            content.extend_from_slice(&decoded.content);
            padding_bytes += decoded.padding_bytes;
        }
        assert!(!decoder.is_direct_copy());
        assert!(!decoder.is_raw_mode());
        let last = decoder
            .feed(&stream[direct_end - 1..direct_end])
            .expect("last padding byte");
        content.extend_from_slice(&last.content);
        padding_bytes += last.padding_bytes;
        assert_eq!(last.completed_blocks, 1);
        assert!(decoder.is_direct_copy());
        assert!(!decoder.is_ended());
        assert!(decoder.is_raw_mode());
        let raw = decoder.feed(&stream[direct_end..]).expect("raw");
        content.extend_from_slice(&raw.content);
        let direct_content = hex_decode(
            fixture["cases"]["direct"]["content_hex"]
                .as_str()
                .expect("direct content"),
        );
        let mut expected = b"hello".to_vec();
        expected.extend_from_slice(&direct_content);
        expected.extend_from_slice(&trailing);
        assert_eq!(content, expected);
        assert_eq!(padding_bytes, 42 + 5);

        let mut bad_prefix = first.clone();
        bad_prefix[0] ^= 0xFF;
        assert_eq!(
            VisionDecoder::new(user_id).feed(&bad_prefix),
            Err(VisionError::UserIdMismatch)
        );
        let mut bad_command_decoder = VisionDecoder::new(user_id);
        let prefix_only = bad_command_decoder.feed(&user_id).expect("user id prefix");
        assert!(prefix_only.content.is_empty());
        assert_eq!(
            bad_command_decoder.feed(&[3, 0, 0, 0, 0]),
            Err(VisionError::UnknownCommand(3))
        );
        let mut zero_decoder = VisionDecoder::new(user_id);
        let zero = zero_decoder.feed(&user_id).expect("uuid");
        assert!(zero.content.is_empty());
        let zero_block = zero_decoder.feed(&[0, 0, 0, 0, 0]).expect("zero block");
        assert!(zero_block.content.is_empty());
        assert_eq!(zero_block.completed_blocks, 1);
        assert_eq!(zero_block.padding_bytes, 0);
        assert!(!zero_decoder.is_raw_mode());
        let empty = VisionDecoder::new(user_id).feed(&[]).expect("empty");
        assert_eq!(empty, VisionDecoded::default());
    }
}
