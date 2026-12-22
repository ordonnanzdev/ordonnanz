# ADR-0030: Portable AppImage candidate beside distro-native Linux desktop packages

- **Status:** accepted
- **Date:** 2026-12-23
- **Deciders:** ordonnanz maintainers
- **Related:** ADR-0023, UI-48, desktop candidate workflow, `apps/ordonnanz-desktop/tauri.conf.json`

## Context

ADR-0023 keeps distro-native packages as the primary Linux distribution channel and keeps
Flatpak/AppImage/self-update paths from bypassing the package manager. The desktop
candidate workflow still needs a single-file Linux artifact for review and portable
manual testing alongside the DEB and RPM packages. Tauri can generate an AppImage from
the same binaries, desktop template and resources already used by the Linux packages.

## Decision

The desktop candidate workflow also builds an unsigned AppImage for Linux x86_64 and
ARM64. It is a review candidate, not a primary distribution channel: it embeds the core
CLI, daemon, server, MCP and helper binaries, the service/polkit paths and the AppStream
metadata, but it does not run maintainer scripts or install system services. The staging
check validates the SquashFS payload and the candidate workflow runs the AppImage with
`APPIMAGE_EXTRACT_AND_RUN=1` and the headless `--smoke` flag. Distro-native DEB/RPM
packages remain the supported channel for privileged helper installation and
package-manager updates.

## Consequences

Reviewers gain a portable Linux artifact that carries the same product binaries and
metadata, and AppImage payload drift fails staging. The AppImage adds a third Linux
bundle target and packaging checks, does not replace the DEB/RPM lifecycle tests, and
must keep its metadata and payload checks synchronized when the core binary set changes.

## Alternatives considered

- **Publish only DEB/RPM candidates:** rejected for this increment because a portable
  single-file artifact is useful for manual review; distro packages still keep primary
  support status.
- **Use the AppImage as the Linux update path:** rejected; ADR-0023 keeps update
  authenticity and helper installation with distro-native packages.
- **Bundle Flatpak instead:** rejected; the privileged helper and TUN lifecycle cannot
  rely on a sandboxed Flatpak runtime here, and the review need is a portable artifact.
