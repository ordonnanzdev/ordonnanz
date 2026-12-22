# ADR 0029 — WireGuard companion key exchange

## Status

Accepted. Defer a managed companion until its per-peer lifecycle can be verified.
Standard WireGuard stays available under the Warn policy where supported.
Require refuses a WireGuard outbound before dialing.

## Context

The standard WireGuard handshake uses X25519 and has an optional 32-byte
pre-shared key (PSK) input. A companion can rotate the PSK outside WireGuard
and conserve the standard handshake and packet layout. The native codec
already accepts the PSK input. [WireGuard protocol specification](https://www.wireguard.com/protocol/).

The product policy requires a verified hybrid exchange for every managed path.
The existence of a configured PSK does not establish how the key was exchanged,
which peer owns it, or whether the current WireGuard session consumed it.
A managed integration must establish those facts before reporting a connection
as protected by hybrid key exchange.

## Options

| Option | Operational requirements | Disposition |
| --- | --- | --- |
| Provision a static WireGuard PSK separately | Generate and distribute a unique high-entropy secret to each peer pair through a trusted channel. Replace it on both ends when the key is retired. Uses the existing codec and targets. | Supported by the standard PSK slot. Keep the current X25519 posture because static provisioning provides no observed hybrid exchange. |
| Use an authenticated companion protocol to supply rotating WireGuard PSKs | Run a second exchange on both peers. Pin the companion peer keys, associate them with the correct WireGuard peer and synchronize updates. Approve an implementation and verify the build and service lifecycle on each supported target. | Best candidate for a future integration. The published companion has an independent peer configuration and a PSK-output interface. [Companion protocol overview](https://rosenpass.eu/about/), [key management interface](https://rosenpass.eu/docs/rosenpass-tool/manuals/rp_manual/). |
| Deploy IKEv2 with a post-quantum PSK or multiple key exchanges | Provision an IKEv2 stack and compatible gateways. Each option protects an IKE security association. Supporting it would add a separate VPN protocol and platform integration. | Treat it as a separate protocol decision. [RFC 8784](https://www.rfc-editor.org/rfc/rfc8784.html), [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html). |

## Conditions for reconsidering a managed companion

- Pin the peer identity and the external implementation or auditable library.
  Prove the selected implementation fits supported Linux, Windows, macOS and
  mobile builds. Verify architecture, licensing and release metadata before
  proposing distribution.
- Establish a typed per-peer installation and acknowledgement path for each
  managed platform. Observe both the successful companion exchange and a fresh
  WireGuard handshake with the expected key generation.
- Exercise initial startup, rotation, reconnect, restart, rollback, expired keys,
  a wrong peer, delayed updates and a lost companion. Require may admit traffic
  only while the matching generation is confirmed on that connection.
- Keep output keys out of logs, process arguments, exported profiles and backups.
  Prove that standard peers still interoperate in Warn and that mixed-mode
  deployments preserve the configured policy.

Open a separate implementation task only after these conditions have an owner
and a test plan.
