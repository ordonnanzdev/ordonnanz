# Fuzz targets

Coverage-guided fuzzing for the parsers. These targets are **not** part of `cargo xtask check`:
they need a nightly toolchain, the stable check already runs 20 000 mutation cases per
decoder through `crates/*/tests/mutation_smoke.rs`, and the CI `fuzz` job runs each target
for 20 000 runs. `protocol_frames` covers WireGuard, Shadowsocks 2022, VLESS, VMess AEAD,
address and REALITY decoding.

```bash
cargo install cargo-fuzz --locked
cargo +nightly fuzz run jsonc -- -runs=20000
cargo +nightly fuzz run protocol_frames -- -runs=20000
```

Rules:

- A panic in a target is a bug report, not a fuzzing artefact; fix the parser, not the target.
- Keep seeds under `fuzz/corpus/<target>/` small and synthetic; never commit captures from a
  real user's traffic.
- A new protocol decoder gets a target before it gets a release.