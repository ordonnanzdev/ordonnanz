//! BLAKE3 derive-key adapter for the fixed, binary VLESS wire contexts.

use blake3::{hazmat::HasherExt as _, platform::Platform};

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const CHUNK_START: u8 = 1;
const CHUNK_END: u8 = 2;
const PARENT: u8 = 4;
const ROOT: u8 = 8;
const DERIVE_KEY_CONTEXT: u8 = 32;
const CHUNK: usize = 1024;

/// Compute the context hash with the library compression primitive, then use
/// its public hazmat API for key material. The wire contexts fit in two chunks.
pub(super) fn derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    let output = if context.len() <= CHUNK {
        let (cv, block, len, flags) = last_block(context, 0);
        Platform::Portable.compress_xof(&cv, &block, len, 0, flags | ROOT)
    } else {
        let mut parent = [0; 64];
        for (index, chunk) in context.chunks(CHUNK).enumerate() {
            let (mut cv, block, len, flags) = last_block(chunk, index as u64);
            Platform::Portable.compress_in_place(&mut cv, &block, len, index as u64, flags);
            for (dest, word) in parent[index * 32..][..32].chunks_exact_mut(4).zip(cv) {
                dest.copy_from_slice(&word.to_le_bytes());
            }
        }
        Platform::Portable.compress_xof(&IV, &parent, 64, 0, DERIVE_KEY_CONTEXT | PARENT | ROOT)
    };
    let mut context_key = [0; 32];
    context_key.copy_from_slice(&output[..32]);
    *blake3::Hasher::new_from_context_key(&context_key)
        .update(material)
        .finalize()
        .as_bytes()
}

fn last_block(chunk: &[u8], counter: u64) -> ([u32; 8], [u8; 64], u8, u8) {
    let mut cv = IV;
    let last = chunk.len().saturating_sub(1) / 64;
    let mut start = CHUNK_START;
    for part in chunk[..last * 64].chunks_exact(64) {
        let mut block = [0; 64];
        block.copy_from_slice(part);
        Platform::Portable.compress_in_place(
            &mut cv,
            &block,
            64,
            counter,
            DERIVE_KEY_CONTEXT | start,
        );
        start = 0;
    }
    let final_bytes = &chunk[last * 64..];
    let mut block = [0; 64];
    block[..final_bytes.len()].copy_from_slice(final_bytes);
    (
        cv,
        block,
        final_bytes.len() as u8,
        DERIVE_KEY_CONTEXT | start | CHUNK_END,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_blake3_derive_key_vector() {
        // BLAKE3 test_vectors/test_vectors.json, 1025-byte input, first 32 output bytes.
        let material: Vec<u8> = (0..1025).map(|index| (index % 251) as u8).collect();
        let key = derive_key(
            b"BLAKE3 2019-12-27 16:29:52 test vectors context",
            &material,
        );
        assert_eq!(
            blake3::Hash::from_bytes(key).to_hex().as_str(),
            "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"
        );
    }

    #[test]
    fn context_framing_matches_the_public_derivation_api_at_boundaries() {
        for size in [0, 16, 63, 64, 65, 1024, 1025, 1120, 1216, 2048] {
            let context = "x".repeat(size);
            assert_eq!(
                derive_key(context.as_bytes(), b"material"),
                blake3::derive_key(&context, b"material")
            );
        }
    }
}
