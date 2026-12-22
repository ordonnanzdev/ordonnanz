//! Mutation smoke: feed the parser tens of thousands of mutated documents.
//!
//! This is not a substitute for `cargo fuzz` with coverage guidance (see `fuzz/`), but it
//! runs on the pinned stable toolchain in every check and proves the property that matters
//! most: arbitrary input never panics, and the same input always produces the same report.

use ordonnanz_config::{MINIMAL_EXAMPLE, check_str};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, limit: usize) -> usize {
        if limit == 0 {
            0
        } else {
            (self.next() % limit as u64) as usize
        }
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    let edits = 1 + rng.below(8);
    for _ in 0..edits {
        if bytes.is_empty() {
            bytes.push(b'{');
            continue;
        }
        match rng.below(3) {
            0 => {
                let index = rng.below(bytes.len());
                bytes[index] = (rng.next() & 0xFF) as u8;
            }
            1 => {
                let index = rng.below(bytes.len());
                bytes.remove(index);
            }
            _ => {
                let index = rng.below(bytes.len());
                bytes.insert(index, (rng.next() & 0xFF) as u8);
            }
        }
    }
    bytes
}

#[test]
fn mutated_documents_never_panic_and_stay_deterministic() {
    let mut rng = Rng(0x5DEE_CE66_D000_0001);
    let seed = MINIMAL_EXAMPLE.as_bytes();

    for _ in 0..20_000 {
        let bytes = mutate(&mut rng, seed);
        let text = String::from_utf8_lossy(&bytes);
        let first = check_str(&text);
        let second = check_str(&text);

        let first_codes: Vec<_> = first.diagnostics.iter().map(|d| d.code).collect();
        let second_codes: Vec<_> = second.diagnostics.iter().map(|d| d.code).collect();
        assert_eq!(first_codes, second_codes);
    }
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut rng = Rng(0xA5A5_0F0F_1234_5678);

    for _ in 0..20_000 {
        let length = rng.below(256);
        let bytes: Vec<u8> = (0..length).map(|_| (rng.next() & 0xFF) as u8).collect();
        let text = String::from_utf8_lossy(&bytes);
        let _ = check_str(&text);
    }
}
