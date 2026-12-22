# ADR-0008: Linux routes and firewall go through `ip` and `nft`

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `40-os-integration.md`, `45-linux-cli-and-xdg.md`, task X-01

## Context

The helper owns the routing table and firewall rules on Linux. The dependency list named
`rtnetlink` for routes and nftables for the firewall. Raw netlink means encoding route
attributes and nftables expressions by hand or through a wrapper: more code inside the one
process that runs as root, and failures that arrive as netlink error codes rather than as a
sentence an operator can search for.

The alternative is the two tools every Linux distribution already ships for exactly this:
`ip` (iproute2) and `nft` (nftables).

## Decision

Apply routes and rulesets by invoking `ip` and `nft` from `LinuxNetwork`
(`ordonnanz-platform::linux::network`), capturing stderr into the error, behind a type that
the helper calls. The seam is deliberately small: add/remove address, add/remove/read default
route, apply/read/remove the `inet ordonnanz` table.

No shell is involved: arguments are passed as a vector, so nothing is word-split or
interpreted. Rulesets go through `nft -f -` on stdin, not through a temporary file.

## Consequences

- Every failure is a command line plus the tool's own message, which is what a bug report
  needs. `ip route show` and `nft list table inet ordonnanz` are also the read-back used by
  the tests.
- The helper depends on `iproute2` and `nftables` being installed; packaging declares them
  as dependencies (`X-07`).
- A netlink backend can replace the implementation later without touching the helper's
  message handling, because the helper only sees `LinuxNetwork`.
- The privileged test runs in a container with `CAP_NET_ADMIN` and `/dev/net/tun`, so the
  behavior is proved on Linux without a developer laptop.