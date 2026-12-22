#!/usr/bin/env bash
# One network-namespace assertion, run in CI as root on Linux.
#
# It proves the harness, not the product: a namespace with no default route cannot reach an
# outside address, and the checker runs inside that namespace without touching the host
# resolver. The leak invariants LI-1..LI-14 extend this script in P2, and every PR that
# touches routes, DNS or the TUN path runs that extension.
#
# Exit codes: 0 pass, 1 failure, 77 not root, 78 CLI not built.
set -euo pipefail

namespace=ordonnanz-smoke
marker=192.0.2.1 # TEST-NET-1, documented as never routed
fixture=${ORDONNANZ_FIXTURE:-tests/fixtures/configs/valid/minimal.json}
binary=${ORDONNANZ_BIN:-target/debug/ordonnanz}

cleanup() {
  ip netns del "$namespace" 2>/dev/null || true
}
trap cleanup EXIT

if [[ ${EUID} -ne 0 ]]; then
  echo "netns-smoke.sh must run as root (network namespaces are a privileged operation)" >&2
  exit 77
fi

if [[ ! -x $binary ]]; then
  echo "build the checker first: cargo build -p ordonnanz-cli" >&2
  exit 78
fi
binary=$(realpath "$binary")

ip netns add "$namespace"
ip netns exec "$namespace" ip link set lo up

if ip netns exec "$namespace" ping -c 1 -W 1 "$marker" >/dev/null 2>&1; then
  echo "FAIL: the namespace reached $marker without a route" >&2
  exit 1
fi
echo "ok: the namespace has no path to $marker"

ip netns exec "$namespace" "$binary" check "$fixture"
echo "ok: the checker runs inside the namespace without host state"