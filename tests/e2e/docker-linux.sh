#!/usr/bin/env bash
# Run the Linux-only checks in a container.
#
# Use this on macOS or Windows: TUN devices, network namespaces and nftables only exist on
# Linux. The container is privileged because `ip netns add` needs CAP_SYS_ADMIN, and it gets
# /dev/net/tun so the platform tests can create a real interface.
#
#   tests/e2e/docker-linux.sh              # workspace tests + namespace smoke
#   tests/e2e/docker-linux.sh --ignored    # also the privileged TUN test
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
image=${ORDONNANZ_LINUX_IMAGE:-ordonnanz-linux-check}
extra=${1:-}

docker build -q -t "$image" -f "$root/tests/e2e/Dockerfile.linux" "$root/tests/e2e" >/dev/null

docker run --rm \
  --privileged \
  --device /dev/net/tun \
  -v "$root":/work \
  -v ordonnanz-cargo-target:/work/target \
  -w /work \
  "$image" \
  bash -c "export PATH=/usr/local/cargo/bin:\$PATH && cargo test --workspace --locked ${extra} && cargo build -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper --locked && tests/e2e/init-units.sh && tests/e2e/netns-smoke.sh && tests/e2e/packaging.sh && tests/e2e/openwrt.sh"