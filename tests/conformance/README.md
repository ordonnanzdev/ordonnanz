# Conformance oracles

This directory holds the only place reference implementations may appear: `sing-box`,
`Xray-core`, `wireguard-go` and friends, pinned by commit, used to prove byte parity and
interoperability (tasks `M-09`, `M-10`, P-03).

Rules:

- Oracle binaries are fetched by the conformance job, never committed and never vendored
  into a shipping artifact or a release bundle.
- A test that needs an oracle is feature-gated so `cargo xtask check` stays hermetic and
  offline.
- Every behavioural claim in the specifications points at a pinned path in
  `examples/specs/full-core-spec/repos/`; the oracle test asserts the same behaviour.

## Harness

The `conformance` package is a separate workspace member with no dependency from the core
crates or apps. `oracles.json` pins each reference binary by upstream commit and names the
environment variable CI uses to point at a built binary (`CONFORMANCE_WIREGUARD_GO`,
`CONFORMANCE_SSSERVER`, `SINGBOX_BIN`, `XRAY_BIN`). Unset variables mean the oracle is
unavailable; the harness never downloads anything and runs binaries without a shell.

`cargo xtask conformance` validates the manifest and reports which oracles are configured
in the current environment. The library provides exact byte comparison with the first
differing offset, manifest validation and release-tree scanning for oracle binary names and
markers; `cargo xtask release --dry-run` also scans `target/release` when present, and the
harness tests prove a synthetic oracle process plus clean/dirty release trees. The
`conformance` feature enables CI-only configured-oracle checks and `live` enables the
ignored live interop tests that arrive with M-10.

With `XRAY_BIN` and `SINGBOX_BIN` set to binaries built from the manifest commits,
run the VLESS Vision XUDP cases on the host being verified:

```sh
cargo xtask test -p ordonnanz-server --test vless_xudp_reference -- --ignored --test-threads=1
```

Each test runs its server on loopback with a temporary configuration, authenticates
it using the fixture certificate, and checks echo replies for the first and subsequent
datagrams on one association.
