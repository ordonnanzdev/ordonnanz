#!/bin/sh
# Install the workspace Rust version into a disposable package-build container.
channel=$(sed -n 's/^channel = "\([^"]*\)"/\1/p' /work/rust-toolchain.toml)
test -n "$channel"
export RUSTUP_HOME=/opt/ordonnanz-toolchain/rustup
export RUSTUP_TOOLCHAIN="$channel"
export PATH="/opt/ordonnanz-toolchain/cargo/bin:$PATH"
installer=$(mktemp)
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 https://sh.rustup.rs -o "$installer"
CARGO_HOME=/opt/ordonnanz-toolchain/cargo sh "$installer" \
    -y --no-modify-path --default-toolchain "$channel" --profile minimal >/dev/null
rm -f "$installer"
rustc --version
