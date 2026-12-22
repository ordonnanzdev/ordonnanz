# Security policy

## Reporting a vulnerability

Report vulnerabilities through a private security advisory on the project's repository.
Include the affected version, the platform, a minimal reproduction and the impact you
believe it has. Do not open a public issue for a tunnel-breaking or key-handling defect.

We aim to acknowledge a report within three working days and to ship a fix or a documented
mitigation for high-severity findings before the next release.

## Threat model summary

| Asset | Threat | Control |
| --- | --- | --- |
| Profile secrets (keys, passwords, UUIDs) | Appearing in logs, errors, crash reports or the panel UI | Redaction by type, no secret in `Debug`, zeroize on drop (`K-04`, `O-04`) |
| Data-plane memory | A parser bug becoming code execution | Rust, no `unsafe` without a SAFETY block, fuzzing on every parser (`K-05`) |
| Privileged operations | The unprivileged core escalating through the helper | Fixed IPC message set, peer credentials plus a per-boot token, packet payloads never cross IPC (`X-01`) |
| Traffic | Leaks through DNS, IPv6 or a source-IP route | Fourteen leak invariants plus probes; no "connected" state without a verified tunnel (`CL-09`) |
| Control plane | An unauthorized mutation or a silent destructive action | Tokens with scopes, rate limits, append-only audit, verified backups (`CP-05`, `CP-08`) |
| Supply chain | A compromised or non-permissive dependency | `deny.toml`, committed lock file, pinned crypto, ADR per new dependency |

## Scope

In scope: the crates and apps in this repository, the generated artifacts and the release
pipeline. Out of scope: reference implementations under `examples/specs/full-core-spec/repos/`
(those are upstream projects; report issues to their maintainers), and third-party operating
system VPN stacks.

## Secret handling

- No configuration or control API ever returns a stored credential.
- Errors carry a stable code and a message that never contains key material.
- Diagnostic bundles and evidence payloads are redacted before export.

The closed security review with findings, fixes and residual boundaries is in
`docs/security-review.md` (`O-09`).